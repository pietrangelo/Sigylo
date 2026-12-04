//! What the model-based tests share: the ports in memory (a Durable
//! Object's storage, a scripted R2 whose calls wait for the harness, a
//! manual clock, ids in the model's order) and a reader of ITF traces.

use core::cell::{Cell, RefCell};
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;

use custody::{
    ChunkStore, ClaimDigest, ClaimToken, CustodyError, DropId, IdSource, ObjectName, RevocationDigest, RevocationToken,
    SealedChunk, SealedPayload, TokenDigest, UnixTime,
};
use serde_json::Value;
use vault::{Clock, KeyValue, LedgerVault, Link, PayloadStore, serve};

// -------------------------------------------------------------------------
// The ports, in memory
// -------------------------------------------------------------------------

/// A Durable Object's storage: an ordered map whose steps roll back on error.
#[derive(Debug, Default)]
pub struct MemKv {
    pub map: RefCell<BTreeMap<String, Vec<u8>>>,
}

impl KeyValue for MemKv {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CustodyError> {
        Ok(self.map.borrow().get(key).cloned())
    }

    fn put(&self, key: &str, value: &[u8]) -> Result<(), CustodyError> {
        self.map.borrow_mut().insert(key.to_string(), value.to_vec());
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), CustodyError> {
        self.map.borrow_mut().remove(key);
        Ok(())
    }

    fn range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<(String, Vec<u8>)>, CustodyError> {
        let map = self.map.borrow();
        Ok(map.range(start.to_string()..end.to_string()).take(limit).map(|(k, v)| (k.clone(), v.clone())).collect())
    }

    fn atomically<T>(&self, step: impl FnOnce() -> Result<T, CustodyError>) -> Result<T, CustodyError> {
        let saved = self.map.borrow().clone();
        let out = step();
        if out.is_err() {
            *self.map.borrow_mut() = saved;
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpKind {
    Put(ObjectName),
    Get(ObjectName),
    Delete(HashSet<ObjectName>),
}

pub type OpResult = Result<Option<Vec<u8>>, CustodyError>;

#[derive(Debug)]
pub struct Op {
    /// The harness key of the future that issued it.
    pub actor: String,
    pub kind: OpKind,
    pub bytes: Option<Vec<u8>>,
    pub result: Option<OpResult>,
    pub taken: bool,
}

/// R2 under the harness's control: every call waits until the harness
/// applies it with an outcome, as the model's R2 actions do.
#[derive(Debug, Default)]
pub struct Bucket {
    pub objects: RefCell<HashMap<ObjectName, Vec<u8>>>,
    pub ops: RefCell<Vec<Op>>,
    /// The actor whose future is being polled.
    pub actor: RefCell<String>,
}

struct Call<'b> {
    bucket: &'b Bucket,
    kind: OpKind,
    bytes: Option<Vec<u8>>,
    slot: Option<usize>,
}

impl Future for Call<'_> {
    type Output = OpResult;

    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<OpResult> {
        let slot = match self.slot {
            Some(slot) => slot,
            None => {
                let mut ops = self.bucket.ops.borrow_mut();
                ops.push(Op {
                    actor: self.bucket.actor.borrow().clone(),
                    kind: self.kind.clone(),
                    bytes: self.bytes.take(),
                    result: None,
                    taken: false,
                });
                let slot = ops.len() - 1;
                drop(ops);
                self.slot = Some(slot);
                slot
            }
        };
        let mut ops = self.bucket.ops.borrow_mut();
        match ops[slot].result.take() {
            Some(result) => {
                ops[slot].taken = true;
                Poll::Ready(result)
            }
            None => Poll::Pending,
        }
    }
}

impl Bucket {
    fn call(&self, kind: OpKind, bytes: Option<Vec<u8>>) -> Call<'_> {
        Call { bucket: self, kind, bytes, slot: None }
    }

    /// The parked call matching `want`, issued by `actor` unless any.
    pub fn parked(&self, actor: Option<&str>, want: impl Fn(&OpKind) -> bool) -> usize {
        let ops = self.ops.borrow();
        let found: Vec<usize> = (0..ops.len())
            .filter(|&i| {
                let op = &ops[i];
                op.result.is_none() && !op.taken && want(&op.kind) && actor.is_none_or(|a| op.actor == a)
            })
            .collect();
        assert_eq!(found.len(), 1, "expected one parked R2 call for {actor:?}, found {}", found.len());
        found[0]
    }

    pub fn parked_delete(&self, actor: &str) -> HashSet<ObjectName> {
        let at = self.parked(Some(actor), |k| matches!(k, OpKind::Delete(_)));
        match &self.ops.borrow()[at].kind {
            OpKind::Delete(names) => names.clone(),
            _ => unreachable!(),
        }
    }

    pub fn apply_put(&self, name: ObjectName, outcome: &str) {
        let at = self.parked(None, |k| *k == OpKind::Put(name));
        let mut ops = self.ops.borrow_mut();
        let bytes = ops[at].bytes.clone().expect("a PUT carries bytes");
        if outcome != "lost" {
            self.objects.borrow_mut().insert(name, bytes);
        }
        ops[at].result = Some(if outcome == "ok" { Ok(None) } else { Err(CustodyError::VaultUnavailable) });
    }

    pub fn apply_get(&self, actor: &str, outcome: &str) {
        let at = self.parked(Some(actor), |k| matches!(k, OpKind::Get(_)));
        let mut ops = self.ops.borrow_mut();
        let OpKind::Get(name) = ops[at].kind.clone() else { unreachable!() };
        ops[at].result = Some(if outcome == "ok" {
            Ok(self.objects.borrow().get(&name).cloned())
        } else {
            Err(CustodyError::VaultUnavailable)
        });
    }

    pub fn apply_delete(&self, actor: &str, outcome: &str, partial: &HashSet<ObjectName>) {
        let at = self.parked(Some(actor), |k| matches!(k, OpKind::Delete(_)));
        let mut ops = self.ops.borrow_mut();
        let OpKind::Delete(names) = ops[at].kind.clone() else { unreachable!() };
        let gone: HashSet<ObjectName> = match outcome {
            "ok" => names,
            "partial" => partial.clone(),
            _ => HashSet::new(),
        };
        for name in &gone {
            self.objects.borrow_mut().remove(name);
        }
        ops[at].result = Some(if outcome == "ok" { Ok(None) } else { Err(CustodyError::VaultUnavailable) });
    }

    pub fn rename(&self, from: &str, to: &str) {
        for op in self.ops.borrow_mut().iter_mut().filter(|op| op.actor == from) {
            op.actor = to.to_string();
        }
    }

    /// Calls whose future was dropped: a GET or DELETE never takes effect
    /// in the model (a PUT already sent still lands).
    pub fn forget_calls_of(&self, actor: &str) {
        for op in self.ops.borrow_mut().iter_mut().filter(|op| op.actor == actor && op.result.is_none()) {
            if !matches!(op.kind, OpKind::Put(_)) {
                op.taken = true;
            }
        }
    }

    pub fn puts_in_flight(&self) -> HashSet<ObjectName> {
        let ops = self.ops.borrow();
        ops.iter()
            .filter(|op| op.result.is_none() && !op.taken)
            .filter_map(|op| match op.kind {
                OpKind::Put(name) => Some(name),
                _ => None,
            })
            .collect()
    }
}

impl PayloadStore for Bucket {
    async fn put(&self, object: &ObjectName, payload: &SealedPayload) -> Result<(), CustodyError> {
        self.call(OpKind::Put(*object), Some(payload.as_bytes().to_vec())).await.map(|_| ())
    }

    async fn get(&self, object: &ObjectName) -> Result<Option<SealedPayload>, CustodyError> {
        self.call(OpKind::Get(*object), None).await?.map(SealedPayload::new).transpose()
    }

    async fn delete(&self, objects: &[ObjectName]) -> Result<(), CustodyError> {
        self.call(OpKind::Delete(objects.iter().copied().collect()), None).await.map(|_| ())
    }
}

impl ChunkStore for &Bucket {
    async fn put(&self, object: &ObjectName, chunk: &SealedChunk) -> Result<(), CustodyError> {
        self.call(OpKind::Put(*object), Some(chunk.as_bytes().to_vec())).await.map(|_| ())
    }

    async fn get(&self, object: &ObjectName) -> Result<Option<SealedChunk>, CustodyError> {
        self.call(OpKind::Get(*object), None).await?.map(SealedChunk::new).transpose()
    }

    async fn delete(&self, objects: &[ObjectName]) -> Result<(), CustodyError> {
        self.call(OpKind::Delete(objects.iter().copied().collect()), None).await.map(|_| ())
    }
}

#[derive(Debug)]
pub struct ManualClock(pub Cell<i64>);

impl Clock for &ManualClock {
    fn now(&self) -> UnixTime {
        UnixTime(self.0.get())
    }
}

/// Ids in the model's order: the n-th object drawn is the model's object n.
#[derive(Debug, Default)]
pub struct Ids {
    pub drops: Cell<u32>,
    pub claims: Cell<u32>,
    pub objects: Cell<u32>,
}

pub fn object_name(n: u32) -> ObjectName {
    let mut bytes = [0xB0; 16];
    bytes[12..].copy_from_slice(&n.to_be_bytes());
    ObjectName::from_array(bytes)
}

pub fn bump(counter: &Cell<u32>) -> u32 {
    counter.set(counter.get() + 1);
    counter.get()
}

impl IdSource for &Ids {
    fn fresh(&self) -> Result<DropId, CustodyError> {
        let mut bytes = [0xD0; 16];
        bytes[12..].copy_from_slice(&bump(&self.drops).to_be_bytes());
        DropId::from_slice(&bytes)
    }

    fn fresh_claim(&self) -> Result<ClaimToken, CustodyError> {
        let mut bytes = [0xC1; 32];
        bytes[28..].copy_from_slice(&bump(&self.claims).to_be_bytes());
        Ok(ClaimToken::from_array(bytes))
    }

    fn fresh_object(&self) -> Result<ObjectName, CustodyError> {
        Ok(object_name(bump(&self.objects)))
    }
}

#[derive(Debug)]
pub struct Digest;

impl TokenDigest for Digest {
    fn digest(&self, token: &RevocationToken) -> RevocationDigest {
        let mut out = *token.expose();
        out.reverse();
        RevocationDigest::from_array(out)
    }

    fn digest_claim(&self, claim: &ClaimToken) -> ClaimDigest {
        let mut out = *claim.expose();
        out.reverse();
        ClaimDigest::from_array(out)
    }
}

#[derive(Debug)]
pub struct World {
    pub kv: MemKv,
    pub bucket: Bucket,
    pub clock: ManualClock,
    pub ids: Ids,
}

pub type Inner<'w> = LedgerVault<&'w MemKv, &'w Bucket, &'w Ids, &'w ManualClock>;

/// The relay's fetch to the Durable Object: a fresh vault per request, as
/// the object builds one per fetch, whose `settle` runs after the reply (the
/// object's `waitUntil`), here when the harness drives it.
pub struct DoLink<'w> {
    pub world: &'w World,
    pub settles: RefCell<Vec<Rc<Inner<'w>>>>,
}

impl Link for DoLink<'_> {
    async fn call(&self, call: Vec<u8>) -> Result<Vec<u8>, CustodyError> {
        let w = self.world;
        let vault = Rc::new(LedgerVault::new(&w.kv, &w.bucket, &w.ids, &w.clock));
        let reply = serve(&*vault, &call).await;
        self.settles.borrow_mut().push(vault);
        Ok(reply)
    }
}

// -------------------------------------------------------------------------
// ITF
// -------------------------------------------------------------------------

pub fn int(v: &Value) -> i64 {
    match v.get("#bigint") {
        Some(Value::String(s)) => s.parse().expect("bigint"),
        _ => v.as_i64().unwrap_or_else(|| panic!("not an int: {v}")),
    }
}

pub fn str_of(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

pub fn entries(v: &Value) -> &Vec<Value> {
    v.get("#map").and_then(Value::as_array).unwrap_or_else(|| panic!("not a map: {v}"))
}

pub fn map_get<'v>(v: &'v Value, key: &Value) -> &'v Value {
    let found = entries(v).iter().find(|pair| pair[0] == *key);
    &found.unwrap_or_else(|| panic!("no key {key} in {v}"))[1]
}

pub fn int_map(v: &Value) -> BTreeMap<i64, i64> {
    entries(v).iter().map(|pair| (int(&pair[0]), int(&pair[1]))).collect()
}

pub fn ints(v: &Value) -> BTreeSet<i64> {
    let items = v.get("#set").and_then(Value::as_array).unwrap_or_else(|| panic!("not a set: {v}"));
    items.iter().map(int).collect()
}

/// One state of the trace, its variables by short name.
pub struct State<'t>(HashMap<&'t str, &'t Value>);

impl<'t> State<'t> {
    pub fn new(raw: &'t Value) -> Self {
        let vars = raw.as_object().expect("state").iter().map(|(k, v)| (k.rsplit("::").next().unwrap(), v));
        Self(vars.collect())
    }

    pub fn var(&self, name: &str) -> &'t Value {
        self.0.get(name).unwrap_or_else(|| panic!("no variable {name}"))
    }

    pub fn action(&self) -> &'t str {
        str_of(self.var("actionTaken"))
    }

    /// A nondeterministic pick of the step that led here.
    pub fn pick(&self, name: &str) -> &'t Value {
        let pick = &self.var("nondetPicks")[name];
        assert_eq!(pick["tag"], "Some", "no pick {name}");
        &pick["value"]
    }

    pub fn int(&self, name: &str) -> i64 {
        int(self.var(name))
    }
}

pub fn model_obj(name: &ObjectName) -> i64 {
    let bytes = name.as_bytes();
    assert_eq!(bytes[..12], [0xB0; 12], "an object the harness did not draw");
    i64::from(u32::from_be_bytes(bytes[12..].try_into().unwrap()))
}

pub fn names(v: &Value) -> HashSet<ObjectName> {
    ints(v).iter().map(|&o| object_name(o as u32)).collect()
}

pub fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// The traces in specs/traces/`model`, or the one MBT_TRACE names when it
/// is one of them.
pub fn traces(model: &str) -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../specs/traces").join(model);
    if let Some(path) = std::env::var_os("MBT_TRACE") {
        let path = PathBuf::from(path);
        return if path.parent().and_then(|p| p.file_name()) == dir.file_name() { vec![path] } else { Vec::new() };
    }
    let mut found: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|p| p.to_string_lossy().ends_with(".itf.json"))
        .collect();
    found.sort();
    found
}
