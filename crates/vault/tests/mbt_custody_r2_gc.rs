//! Model-based tests: replays the ITF traces of `specs/custody_r2_gc.qnt`
//! (written by `specs/gen_traces.sh`) step by step against the real custody
//! stack: `Custodian` -> `RemoteVault` -> the wire -> `LedgerVault` ->
//! `Ledger`, over an in-memory Durable Object storage and a scripted R2.
//!
//! Every action of the model is either the moment an R2 call takes effect
//! (the scripted bucket applies it, with the outcome the model chose) or a
//! poll of the future that was waiting on it, which runs the next ledger
//! steps up to the next R2 call. After each step the Rust state is read back
//! (the deposit record, the garbage index, the bucket, the PUTs in flight)
//! and must equal the model's. A trace that does not replay means the model
//! and the code disagree on what an interleaving does.

mod mbt;

use core::cell::{Cell, RefCell};
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use custody::{
    ChunkCount, ChunkIndex, ClaimToken, Custodian, CustodyError, DropId, Lifetime, MAX_CHUNK_LEN, MIN_CHUNK_LEN,
    MIN_PAYLOAD_LEN, ObjectName, Released, Retention, RevocationToken, SealedChunk, SealedPayload, TokenDigest,
    UnixTime,
};
use mbt::*;
use serde_json::Value;
use vault::core::keys;
use vault::{DepositRecord, GarbageEntry, KeyValue, RemoteVault};

/// The model's minute 0.
const BASE: i64 = 1_800_000_000;

type Relay<'w> = Custodian<RemoteVault<&'w DoLink<'w>>, &'w Bucket, Digest, &'w Ids>;

fn big(n: i64) -> Value {
    serde_json::json!({ "#bigint": n.to_string() })
}

fn reader<'t>(s: &State<'t>, r: &str) -> &'t Value {
    map_get(s.var("readers"), &Value::String(r.to_string()))
}

fn reader_pc<'t>(s: &State<'t>, r: &str) -> &'t str {
    str_of(&reader(s, r)["pc"])
}

fn upload_pc<'t>(s: &State<'t>, o: i64) -> &'t str {
    str_of(&map_get(s.var("uploads"), &big(o))["pc"])
}

// -------------------------------------------------------------------------
// The harness
// -------------------------------------------------------------------------

#[derive(Debug)]
enum Outcome {
    Deposited(Result<DropId, CustodyError>),
    Unit(Result<(), CustodyError>),
    Opened(Result<custody::Opened, CustodyError>),
    Released(Result<Released, CustodyError>),
    Collected(Result<usize, CustodyError>),
    Done,
}

type Fut<'r> = Pin<Box<dyn Future<Output = Outcome> + 'r>>;

fn retention_of(name: &str) -> Retention {
    if name == "burn" { Retention::BurnAfterReading } else { Retention::UntilExpiry }
}

fn manifest() -> SealedPayload {
    SealedPayload::new(vec![0x4D; MIN_PAYLOAD_LEN]).unwrap()
}

/// The bytes of chunk `index` uploaded under object `obj`: full but for the
/// last chunk, and tagged with the object so a hand-out can be traced back.
fn chunk_bytes(chunks: i64, index: i64, obj: i64) -> Vec<u8> {
    let len = if index + 1 == chunks { MIN_CHUNK_LEN } else { MAX_CHUNK_LEN };
    let mut bytes = vec![0xC0; len];
    bytes[0] = obj as u8;
    bytes[1] = index as u8;
    bytes
}

fn token() -> RevocationToken {
    RevocationToken::from_slice(&[7; 32]).unwrap()
}

struct Harness<'r> {
    world: &'r World,
    relay: &'r Relay<'r>,
    link: &'r DoLink<'r>,
    futures: HashMap<String, Fut<'r>>,
    chunks: i64,
    id: Option<DropId>,
    claims: HashMap<String, ClaimToken>,
}

impl<'r> Harness<'r> {
    fn start(&mut self, key: &str, future: Fut<'r>) -> Option<Outcome> {
        assert!(!self.futures.contains_key(key), "{key} is already running");
        self.futures.insert(key.to_string(), future);
        self.poll(key)
    }

    /// Polls `key` once; its output if it finished.
    fn poll(&mut self, key: &str) -> Option<Outcome> {
        *self.world.bucket.actor.borrow_mut() = key.to_string();
        let future = self.futures.get_mut(key).unwrap_or_else(|| panic!("{key} is not running"));
        match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(out) => {
                self.futures.remove(key);
                Some(out)
            }
            Poll::Pending => None,
        }
    }

    fn finish(&mut self, key: &str) -> Outcome {
        self.poll(key).unwrap_or_else(|| panic!("{key} is still waiting"))
    }

    fn rename(&mut self, from: &str, to: &str) {
        let future = self.futures.remove(from).unwrap_or_else(|| panic!("{from} is not running"));
        assert!(self.futures.insert(to.to_string(), future).is_none(), "{to} is already running");
        self.world.bucket.rename(from, to);
    }

    /// A future waiting on a deletion becomes the model's job, keyed by the
    /// lowest object it deletes.
    fn becomes_job(&mut self, key: &str) {
        let names = self.world.bucket.parked_delete(key);
        let lowest = names.iter().map(model_obj).min().expect("a deletion names objects");
        self.rename(key, &format!("job:{lowest}"));
    }

    /// The vaults whose reply went out run `settle`: those with something
    /// to delete wait on R2 as jobs.
    fn settle(&mut self) {
        let vaults: Vec<_> = self.link.settles.borrow_mut().drain(..).collect();
        for vault in vaults {
            if self
                .start(
                    "settle",
                    Box::pin(async move {
                        vault.settle().await;
                        Outcome::Done
                    }),
                )
                .is_none()
            {
                self.becomes_job("settle");
            }
        }
    }

    fn drop_futures(&mut self, prefix: &str) {
        let keys: Vec<String> = self.futures.keys().filter(|k| k.starts_with(prefix)).cloned().collect();
        for key in keys {
            self.futures.remove(&key);
            self.world.bucket.forget_calls_of(&key);
        }
    }

    fn id(&self) -> DropId {
        self.id.expect("the deposit was filed")
    }

    fn step(&mut self, before: &State<'_>, after: &State<'_>) {
        let action = after.action();
        let relay = self.relay;
        match action {
            "reservePayload" => {
                let ret = retention_of(str_of(before.var("retention")));
                let life = Lifetime::from_seconds(before.int("lifetime") as u32 * 60).unwrap();
                let future: Fut<'r> = if self.chunks > 0 {
                    let count = ChunkCount::new(self.chunks as u16).unwrap();
                    Box::pin(async move {
                        let receipt = relay.deposit_file(manifest(), count, ret, life, Some(&token())).await;
                        Outcome::Deposited(receipt.map(|r| r.id))
                    })
                } else {
                    Box::pin(async move {
                        Outcome::Deposited(relay.deposit(manifest(), ret, life, Some(&token())).await.map(|r| r.id))
                    })
                };
                assert!(self.start("upload:1", future).is_none(), "the payload's PUT waits on R2");
            }
            "reserveChunk" => {
                let i = int(after.pick("i"));
                let o = before.int("nextObj");
                let (id, bytes) = (self.id(), chunk_bytes(self.chunks, i, o));
                let index = ChunkIndex::new(i as u16).unwrap();
                let future: Fut<'r> = Box::pin(async move {
                    Outcome::Unit(relay.put_chunk(&id, index, SealedChunk::new(bytes).unwrap()).await)
                });
                assert!(self.start(&format!("upload:{o}"), future).is_none(), "the chunk's PUT waits on R2");
            }
            "land" => {
                let o = int(after.pick("o"));
                let outcome = str_of(after.pick("outcome"));
                self.world.bucket.apply_put(object_name(o as u32), outcome);
                if upload_pc(before, o) == "putting" && outcome != "ok" {
                    match self.finish(&format!("upload:{o}")) {
                        Outcome::Deposited(Err(_)) | Outcome::Unit(Err(_)) => {}
                        other => panic!("a failed PUT must fail the upload: {other:?}"),
                    }
                }
            }
            "commitDeposit" => match upload_pc(after, 1) {
                "done" => match self.finish("upload:1") {
                    Outcome::Deposited(Ok(id)) => self.id = Some(id),
                    other => panic!("the deposit should be filed: {other:?}"),
                },
                _ => {
                    assert!(self.poll("upload:1").is_none(), "a refused deposit discards its payload");
                    self.becomes_job("upload:1");
                }
            },
            "recordChunk" => {
                let o = int(after.pick("o"));
                let key = format!("upload:{o}");
                if upload_pc(after, o) == "done" {
                    assert!(matches!(self.finish(&key), Outcome::Unit(Ok(()))), "chunk {o} should be recorded");
                } else {
                    assert!(self.poll(&key).is_none(), "a refused chunk is discarded");
                    self.becomes_job(&key);
                }
            }
            "revoke" => {
                let id = self.id();
                let future: Fut<'r> = Box::pin(async move { Outcome::Unit(relay.revoke(&id, &token()).await) });
                assert!(self.start("revoke", future).is_none(), "a revocation deletes from R2");
                self.becomes_job("revoke");
            }
            "find" => {
                let r = str_of(after.pick("r"));
                let id = self.id();
                let future: Fut<'r> = Box::pin(async move { Outcome::Opened(relay.open(&id).await) });
                assert!(self.start(&format!("open:{r}"), future).is_none(), "{r} reads the payload from R2");
            }
            "getPayload" => {
                let r = str_of(after.pick("r"));
                let key = format!("open:{r}");
                self.world.bucket.apply_get(&key, str_of(after.pick("outcome")));
                if reader_pc(after, r) == "done" {
                    assert!(matches!(self.finish(&key), Outcome::Opened(Err(_))), "{r} gets nothing");
                }
            }
            "commitOpen" => {
                let r = str_of(after.pick("r"));
                let opened = match self.finish(&format!("open:{r}")) {
                    Outcome::Opened(result) => result,
                    other => panic!("{other:?}"),
                };
                let delivered = reader_pc(after, r) == "opened" || after.int("opens") > before.int("opens");
                match opened {
                    Ok(opened) if delivered => {
                        assert_eq!(opened.payload, manifest());
                        if let Some(claim) = opened.claim {
                            self.claims.insert(r.to_string(), claim);
                        }
                    }
                    Err(CustodyError::NotFound) if !delivered => {}
                    other => panic!("{r}'s open disagrees with the model: {other:?}"),
                }
            }
            "openChunk" => {
                let r = str_of(after.pick("r"));
                let i = int(after.pick("i"));
                let (id, claim) = (self.id(), self.claims.get(r).cloned());
                let index = ChunkIndex::new(i as u16).unwrap();
                let future: Fut<'r> =
                    Box::pin(async move { Outcome::Released(relay.release_chunk(&id, index, claim.as_ref()).await) });
                let out = self.start(&format!("chunk:{r}"), future);
                match reader_pc(after, r) {
                    "chunkRef" => assert!(out.is_none(), "{r} reads chunk {i} from R2"),
                    _ => assert!(matches!(out, Some(Outcome::Released(Err(_)))), "{r} may not have chunk {i}"),
                }
            }
            "getChunk" => {
                let r = str_of(after.pick("r"));
                let key = format!("chunk:{r}");
                self.world.bucket.apply_get(&key, str_of(after.pick("outcome")));
                if reader_pc(after, r) != "gotChunk" {
                    assert!(matches!(self.finish(&key), Outcome::Released(Err(_))), "{r} gets nothing");
                }
            }
            "release" => {
                let r = str_of(after.pick("r"));
                let reader = reader(before, r);
                let (i, o) = (int(&reader["idx"]), int(&reader["obj"]));
                let handed = |s: &State<'_>| int_map(s.var("handCount")).values().sum::<i64>();
                let released = match self.finish(&format!("chunk:{r}")) {
                    Outcome::Released(result) => result,
                    other => panic!("{other:?}"),
                };
                match released {
                    Ok(released) if handed(after) > handed(before) => {
                        assert_eq!(released.chunk.as_bytes(), &chunk_bytes(self.chunks, i, o)[..], "chunk {i}");
                        if let Some(object) = released.burned {
                            assert_eq!(object, object_name(o as u32));
                            let future: Fut<'r> = Box::pin(async move {
                                relay.discard(core::slice::from_ref(&object)).await;
                                Outcome::Done
                            });
                            assert!(self.start("discard", future).is_none(), "a burned chunk leaves R2");
                            self.becomes_job("discard");
                        }
                    }
                    Err(CustodyError::NotFound) if handed(after) == handed(before) => {}
                    other => panic!("{r}'s chunk {i} disagrees with the model: {other:?}"),
                }
            }
            "discardDelete" => {
                let k = int(after.pick("k"));
                let outcome = str_of(after.pick("outcome"));
                let key = format!("job:{k}");
                self.world.bucket.apply_delete(&key, outcome, &names(after.pick("sub")));
                if outcome != "ok" {
                    assert!(matches!(self.finish(&key), Outcome::Done | Outcome::Unit(_) | Outcome::Deposited(_)));
                }
            }
            "discardForget" => {
                let k = int(after.pick("k"));
                self.finish(&format!("job:{k}"));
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
                        let listed: HashSet<ObjectName> =
                            ints(&after.var("cron")["objs"]).iter().map(|&o| object_name(o as u32)).collect();
                        assert_eq!(self.world.bucket.parked_delete("cron"), listed, "the batch listed");
                    }
                    _ => assert!(matches!(out, Some(Outcome::Collected(Ok(0)))), "nothing was due"),
                }
            }
            "gcDelete" => {
                let outcome = str_of(after.pick("outcome"));
                self.world.bucket.apply_delete("cron", outcome, &names(after.pick("sub")));
                if outcome != "ok" {
                    assert!(matches!(self.finish("cron"), Outcome::Collected(Err(_))), "the cron run stops");
                }
            }
            "gcForget" => {
                assert!(matches!(self.finish("cron"), Outcome::Collected(Ok(n)) if n > 0));
            }
            "tick" => {
                let d = int(after.pick("d"));
                self.world.clock.0.set(self.world.clock.0.get() + d * 60);
            }
            "evict" => {
                for prefix in ["upload:", "open:", "chunk:", "job:", "cron", "revoke", "settle", "discard"] {
                    self.drop_futures(prefix);
                }
                self.link.settles.borrow_mut().clear();
            }
            "lifecycleExpire" => {
                let o = int(after.pick("o"));
                assert!(self.world.bucket.objects.borrow_mut().remove(&object_name(o as u32)).is_some());
            }
            other => panic!("unknown action {other}"),
        }
        self.settle();
    }

    /// The Rust state must be the model's.
    fn check(&self, s: &State<'_>, step: usize) {
        let at = |what: &str| format!("step {step} ({}): {what}", s.action());
        let minutes = |t: UnixTime| (t.0 - BASE) / 60;
        let kv = &self.world.kv;

        // The deposit record.
        let dep = s.var("dep");
        let record = self.id.and_then(|id| kv.get(&keys::deposit(&id)).unwrap());
        let record = record.map(|bytes| DepositRecord::decode(&bytes).expect("a record that decodes"));
        assert_eq!(record.is_some(), dep["present"] == true, "{}", at("the deposit is there"));
        if let Some(record) = record {
            assert_eq!(record.retention, retention_of(str_of(&dep["retention"])), "{}", at("retention"));
            assert_eq!(minutes(record.expires_at), int(&dep["expiresAt"]), "{}", at("expiry"));
            assert_eq!(record.payload.object, object_name(int(&dep["payload"]) as u32), "{}", at("payload"));
            assert_eq!(record.completes_at.map_or(-1, minutes), int(&dep["completesAt"]), "{}", at("completesAt"));
            let claim = str_of(&dep["claim"]);
            let expected = (!claim.is_empty()).then(|| Digest.digest_claim(&self.claims[claim]));
            assert_eq!(record.claim, expected, "{}", at("claim"));
            let slots: Vec<i64> =
                record.chunks.unwrap_or_default().iter().map(|s| s.map_or(0, |s| model_obj(&s.object))).collect();
            let model: Vec<i64> = int_map(&dep["slots"]).values().copied().collect();
            assert_eq!(slots, model, "{}", at("slots"));
        }

        // The garbage: both indexes, object by object.
        let model_garbage: BTreeMap<i64, i64> =
            int_map(s.var("garbage")).into_iter().filter(|(_, d)| *d >= 0).collect();
        let entries: BTreeMap<i64, i64> = kv
            .range("o", "p", usize::MAX)
            .unwrap()
            .into_iter()
            .map(|(key, value)| {
                let name = ObjectName::from_slice(&hex(&key[1..])).unwrap();
                (model_obj(&name), minutes(GarbageEntry::decode(&value).unwrap().due))
            })
            .collect();
        assert_eq!(entries, model_garbage, "{}", at("garbage entries"));
        let index: BTreeMap<i64, i64> = kv
            .range(keys::GARBAGE, "h", usize::MAX)
            .unwrap()
            .into_iter()
            .map(|(key, _)| {
                let (due, name) = keys::parse_garbage(&key).unwrap();
                (model_obj(&name), minutes(due))
            })
            .collect();
        assert_eq!(index, model_garbage, "{}", at("garbage index"));

        // R2 and the PUTs in flight.
        let stored: BTreeSet<i64> = self.world.bucket.objects.borrow().keys().map(model_obj).collect();
        let model_stored: BTreeSet<i64> =
            int_map(s.var("objects")).into_iter().filter(|(_, at)| *at >= 0).map(|(o, _)| o).collect();
        assert_eq!(stored, model_stored, "{}", at("objects in R2"));
        let putting: BTreeSet<i64> = self.world.bucket.puts_in_flight().iter().map(model_obj).collect();
        let model_putting: BTreeSet<i64> =
            int_map(s.var("puts")).into_iter().filter(|(_, at)| *at >= 0).map(|(o, _)| o).collect();
        assert_eq!(putting, model_putting, "{}", at("PUTs in flight"));
        assert_eq!(minutes(UnixTime(self.world.clock.0.get())), s.int("now"), "{}", at("clock"));
    }
}

fn replay(path: &Path) -> usize {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let trace: Value = serde_json::from_str(&text).expect("ITF JSON");
    let states: Vec<State<'_>> = trace["states"].as_array().expect("states").iter().map(State::new).collect();
    let chunks = int_map(states[0].var("tries")).len() as i64;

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
        id: None,
        claims: HashMap::new(),
    };

    harness.check(&states[0], 0);
    for (n, pair) in states.windows(2).enumerate() {
        harness.step(&pair[0], &pair[1]);
        harness.check(&pair[1], n + 1);
    }
    states.len() - 1
}

#[test]
fn every_trace_of_the_model_replays_on_the_real_vault() {
    // MBT_TRACE=<path> replays one trace, to debug it.
    let traces = traces("custody_r2_gc");
    if std::env::var_os("MBT_TRACE").is_none() {
        assert!(!traces.is_empty(), "no trace: run specs/gen_traces.sh");
    }
    for path in traces {
        let steps = replay(&path);
        println!("{}: {steps} steps replayed", path.display());
    }
}
