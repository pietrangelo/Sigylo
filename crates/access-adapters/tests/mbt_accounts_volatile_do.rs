//! Model-based tests: replays the ITF traces of
//! `specs/accounts_volatile_do.qnt` (written by `specs/gen_traces.sh`) step
//! by step against the real stack: a [`Gatekeeper`] with the real OPAQUE,
//! device passes and session digests, over [`RemoteAccounts`] and the
//! [`VaultThrottle`], whose link carries each request to [`serve_accounts`]
//! on an [`AccountLedger`] and its [`Scratch`], as the accounts Durable
//! Object does.
//!
//! Each client's use case is a future, and each request it makes to the
//! object waits for the harness: one model step lets exactly one request
//! through, so the requests of different use cases interleave as the trace
//! says (a login's record read, the name changing hands, then its open).
//! The devices run the real OPAQUE client: a KE3 comes only out of the right
//! password. What the relay answered must be what the model says; after
//! every step the account, the keyring, the sessions, the memory's logins,
//! counters and pools, and the clock must equal the model's.

use core::cell::{Cell, RefCell};
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use access::{
    AccessError, AccountId, Gatekeeper, Keyring, KeyringSnapshot, KeyringVersion, LoginChallenge, Member, OpaqueServer,
    Password, PendingLogin, PendingRegistration, RegistrationRecord, RegistrationResponse, Session, SessionDigester,
    UnixTime, Username,
};
use access_adapters::{HkdfKeyringKdf, OpaqueDevice, OpaqueKeys, RandomTokens, throttle_bucket};
use custody::CustodyError;
use serde_json::Value;
use vault::core::{AccountRecord, KeyringRecord, SessionRecord, account_keys};
use vault::{AccountLedger, Clock, KeyValue, Link, RemoteAccounts, Scratch, VaultThrottle, serve_accounts};

/// The model's second 0.
const BASE: i64 = 1_800_000_000;
/// Bytes in one of the model's memory units (COUNTER_COST).
const UNIT: i64 = 128;
/// Attempts a minute per budget: LIMIT of the instances replayed.
const LIMIT: u16 = 1;

// -------------------------------------------------------------------------
// The accounts object, in memory
// -------------------------------------------------------------------------

/// An ordered map with transactions, as a Durable Object's storage is.
#[derive(Debug, Default)]
struct MemoryKv(RefCell<BTreeMap<String, Vec<u8>>>);

impl KeyValue for MemoryKv {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CustodyError> {
        Ok(self.0.borrow().get(key).cloned())
    }

    fn put(&self, key: &str, value: &[u8]) -> Result<(), CustodyError> {
        self.0.borrow_mut().insert(key.to_string(), value.to_vec());
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), CustodyError> {
        self.0.borrow_mut().remove(key);
        Ok(())
    }

    fn range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<(String, Vec<u8>)>, CustodyError> {
        let map = self.0.borrow();
        let range = map.range::<str, _>((core::ops::Bound::Included(start), core::ops::Bound::Excluded(end)));
        Ok(range.take(limit).map(|(k, v)| (k.clone(), v.clone())).collect())
    }

    fn atomically<T>(&self, step: impl FnOnce() -> Result<T, CustodyError>) -> Result<T, CustodyError> {
        let before = self.0.borrow().clone();
        let out = step();
        if out.is_err() {
            *self.0.borrow_mut() = before;
        }
        out
    }
}

#[derive(Debug)]
struct ManualClock(Cell<i64>);

impl Clock for ManualClock {
    fn now(&self) -> custody::UnixTime {
        custody::UnixTime(self.0.get())
    }
}

/// The accounts object: its storage, its memory (which a restart replaces)
/// and its clock.
#[derive(Debug)]
struct World {
    kv: MemoryKv,
    scratch: RefCell<Scratch>,
    clock: ManualClock,
}

impl World {
    fn now(&self) -> UnixTime {
        UnixTime(self.clock.0.get())
    }
}

/// Lets one request through when the harness opens it.
struct Turn<'a>(&'a Cell<bool>);

impl Future for Turn<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.0.replace(false) { Poll::Ready(()) } else { Poll::Pending }
    }
}

/// One client's way to the object: each request waits for its turn, then
/// runs on the object at once, as the object runs one request at a time.
struct Gate<'w> {
    world: &'w World,
    open: Rc<Cell<bool>>,
}

impl Link for Gate<'_> {
    async fn call(&self, call: Vec<u8>) -> Result<Vec<u8>, CustodyError> {
        Turn(&self.open).await;
        let scratch = self.world.scratch.borrow();
        let ledger = AccountLedger::new(&self.world.kv, &scratch, &self.world.clock);
        Ok(serve_accounts(&ledger, &call))
    }
}

// -------------------------------------------------------------------------
// The relay and the devices
// -------------------------------------------------------------------------

fn keys() -> OpaqueKeys {
    OpaqueKeys::from_seed(&[9; 32]).unwrap()
}

fn name() -> Username {
    Username::new("the-name").unwrap()
}

fn device() -> Member<OpaqueDevice, HkdfKeyringKdf> {
    Member::new(OpaqueDevice, HkdfKeyringKdf)
}

/// Each person's password; mallory's is her guess at alice's (and her own,
/// if she registers the name).
fn password(client: &str) -> Password {
    let text: &[u8] = match client {
        "d1" | "d2" => b"alice's correct horse",
        "b" => b"bob's battery staple",
        _ => b"mallory's best guess",
    };
    Password::new(text.to_vec()).unwrap()
}

/// What a use case ended with.
#[derive(Debug)]
enum Outcome {
    Response(Result<RegistrationResponse, AccessError>),
    Unit(Result<(), AccessError>),
    Challenge(Result<LoginChallenge, AccessError>),
    Signed(Result<Session, AccessError>),
    Snapshot(Result<KeyringSnapshot, AccessError>),
    Version(Result<KeyringVersion, AccessError>),
    Purged(Result<u64, AccessError>),
}

type Fut<'w> = Pin<Box<dyn Future<Output = Outcome> + 'w>>;

/// Runs `body` on a relay built as the Worker builds one per request, with
/// its clock read now, over `gate`.
macro_rules! relay_call {
    ($world:expr, $gate:expr, $limit:expr, |$relay:ident| $body:expr) => {{
        let world: &World = $world;
        let open = $gate;
        let limit: u16 = $limit;
        Box::pin(async move {
            let link = Gate { world, open };
            let store = RemoteAccounts::new(&link, throttle_bucket);
            let throttle = VaultThrottle::new(&store, limit, throttle_bucket);
            let $relay = Gatekeeper::new(
                keys(),
                &store,
                RandomTokens,
                keys().session_digest(),
                throttle,
                keys().passes(world.now()),
            );
            $body
        }) as Fut<'_>
    }};
}

/// A device and what it holds.
#[derive(Default)]
struct Device {
    registration: Option<PendingRegistration<<OpaqueDevice as access::OpaqueClient>::Registration>>,
    record: Option<RegistrationRecord>,
    login: Option<PendingLogin<<OpaqueDevice as access::OpaqueClient>::Login>>,
    ke3: Option<(access::LoginHandle, access::CredentialFinalization)>,
    /// The session whose token it uses.
    token: Option<Session>,
    /// The session whose pass it keeps for its next logins.
    pass: Option<Session>,
}

// -------------------------------------------------------------------------
// ITF
// -------------------------------------------------------------------------

fn int(v: &Value) -> i64 {
    match v.get("#bigint") {
        Some(Value::String(s)) => s.parse().expect("bigint"),
        _ => v.as_i64().unwrap_or_else(|| panic!("not an int: {v}")),
    }
}

fn str_of(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn entries(v: &Value) -> &Vec<Value> {
    v.get("#map").and_then(Value::as_array).unwrap_or_else(|| panic!("not a map: {v}"))
}

fn map_get<'v>(v: &'v Value, key: &Value) -> &'v Value {
    let found = entries(v).iter().find(|pair| pair[0] == *key);
    &found.unwrap_or_else(|| panic!("no key {key} in {v}"))[1]
}

fn map_int(v: &Value, key: i64) -> &Value {
    let found = entries(v).iter().find(|pair| int(&pair[0]) == key);
    &found.unwrap_or_else(|| panic!("no key {key} in {v}"))[1]
}

fn ints(v: &Value) -> BTreeSet<i64> {
    let items = v.get("#set").and_then(Value::as_array).unwrap_or_else(|| panic!("not a set: {v}"));
    items.iter().map(int).collect()
}

/// One state of the trace, its variables by short name.
struct State<'t>(HashMap<&'t str, &'t Value>);

impl<'t> State<'t> {
    fn new(raw: &'t Value) -> Self {
        Self(raw.as_object().expect("state").iter().map(|(k, v)| (k.rsplit("::").next().unwrap(), v)).collect())
    }

    fn var(&self, name: &str) -> &'t Value {
        self.0.get(name).unwrap_or_else(|| panic!("no variable {name}"))
    }

    fn int(&self, name: &str) -> i64 {
        int(self.var(name))
    }

    fn action(&self) -> &'t str {
        str_of(self.var("actionTaken"))
    }

    fn pick(&self, name: &str) -> &'t Value {
        let pick = &self.var("nondetPicks")[name];
        assert_eq!(pick["tag"], "Some", "no pick {name}");
        &pick["value"]
    }

    fn client(&self, c: &str) -> &'t Value {
        map_get(self.var("cli"), &Value::String(c.to_string()))
    }

    fn shown(&self, c: &str) -> &'t str {
        str_of(&self.client(c)["shown"])
    }

    fn call(&self, c: &str) -> &'t Value {
        map_get(self.var("calls"), &Value::String(c.to_string()))
    }
}

fn traces() -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../specs/traces/accounts_volatile_do");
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

/// The keyring a device seals: the relay sees only bytes.
fn keyring_bytes(changes: &BTreeSet<i64>, generation: i64) -> Keyring {
    let list: Vec<String> = changes.iter().map(i64::to_string).collect();
    Keyring::new(format!("gen={generation};changes={}", list.join(",")).into_bytes()).unwrap()
}

// -------------------------------------------------------------------------
// The harness
// -------------------------------------------------------------------------

struct Harness<'w> {
    world: &'w World,
    limit: u16,
    account: AccountId,
    gates: HashMap<String, Rc<Cell<bool>>>,
    futures: HashMap<String, Fut<'w>>,
    devices: HashMap<String, Device>,
    /// Model record -> the record filed.
    records: HashMap<i64, RegistrationRecord>,
    /// Model token -> the session handed out.
    sessions: HashMap<i64, Session>,
}

impl<'w> Harness<'w> {
    fn gate(&self, c: &str) -> Rc<Cell<bool>> {
        self.gates.get(c).unwrap().clone()
    }

    fn device(&mut self, c: &str) -> &mut Device {
        self.devices.get_mut(c).unwrap()
    }

    /// Lets the next request of `c`'s use case through, and polls it: it
    /// must make exactly that request, then end or wait for the next.
    fn turn(&mut self, c: &str) -> Option<Outcome> {
        let gate = self.gate(c);
        gate.set(true);
        let future = self.futures.get_mut(c).unwrap_or_else(|| panic!("{c} has no call running"));
        let out = match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(out) => {
                self.futures.remove(c);
                Some(out)
            }
            Poll::Pending => None,
        };
        assert!(!gate.get(), "{c}: no request went through");
        out
    }

    fn start(&mut self, c: &str, future: Fut<'w>) -> Option<Outcome> {
        assert!(!self.futures.contains_key(c), "{c} already has a call running");
        self.futures.insert(c.to_string(), future);
        self.turn(c)
    }

    fn ended(&mut self, c: &str, out: Option<Outcome>) -> Outcome {
        out.unwrap_or_else(|| panic!("{c}: the call should have ended"))
    }

    fn token(&self, c: &str) -> Session {
        self.devices[c].token.clone().unwrap_or_else(|| panic!("{c} holds no token"))
    }

    fn step(&mut self, before: &State<'_>, after: &State<'_>) {
        let action = after.action();
        let world = self.world;
        let limit = self.limit;
        let client = || str_of(after.pick("c")).to_string();
        match action {
            "regStart" => {
                let c = client();
                let (request, pending) = device().begin_registration(password(&c)).unwrap();
                self.device(&c).registration = Some(pending);
                let future = relay_call!(world, self.gate(&c), limit, |relay| Outcome::Response(
                    relay.registration_response(&name(), &request).await
                ));
                let out = self.start(&c, future);
                if after.shown(&c) == "taken" {
                    let out = self.ended(&c, out);
                    assert!(matches!(out, Outcome::Response(Err(AccessError::AlreadyRegistered))), "{c}: {out:?}");
                } else {
                    assert!(out.is_none(), "{c}: {out:?}");
                }
            }
            "regAdmit" => {
                let c = client();
                let out = self.turn(&c);
                match self.ended(&c, out) {
                    Outcome::Response(Ok(response)) => {
                        assert_eq!(str_of(&after.client(&c)["pc"]), "registering");
                        let pending = self.device(&c).registration.take().unwrap();
                        let (record, _) = device().finish_registration(pending, &response).unwrap();
                        self.device(&c).record = Some(record);
                    }
                    Outcome::Response(Err(AccessError::Throttled)) => assert_eq!(after.shown(&c), "throttled"),
                    other => panic!("{c}: {other:?}"),
                }
            }
            "enroll" => {
                let c = client();
                let record = self.device(&c).record.take().unwrap();
                let filed = record.clone();
                let future = relay_call!(world, self.gate(&c), limit, |relay| Outcome::Unit(
                    relay.register(&name(), &record).await
                ));
                let out = self.start(&c, future);
                match (self.ended(&c, out), after.shown(&c)) {
                    (Outcome::Unit(Ok(())), "registered") => {
                        self.records.insert(before.int("nextRec"), filed);
                    }
                    (Outcome::Unit(Err(AccessError::AlreadyRegistered)), "taken") => {}
                    (Outcome::Unit(Err(AccessError::StoreUnavailable)), "unavailable") => {}
                    (other, shown) => panic!("{c}: {other:?}, the model shows {shown}"),
                }
            }
            "loginStart" => {
                let c = client();
                let (request, pending) = device().begin_login(password(&c)).unwrap();
                self.device(&c).login = Some(pending);
                let pass = self.device(&c).pass.clone();
                let shows_pass = pass.is_some();
                let future = relay_call!(world, self.gate(&c), limit, |relay| Outcome::Challenge(
                    relay.begin_login(&name(), &request, pass.as_ref().map(|s| &s.pass)).await
                ));
                let out = self.start(&c, future);
                assert!(out.is_none(), "{c}: {out:?}");
                let budget = str_of(&after.call(&c)["budget"]);
                // Only a device showing a pass may spend a device budget.
                assert!(budget != "device" || shows_pass, "{c}: budget {budget}");
            }
            "loginAdmit" => {
                let c = client();
                let out = self.turn(&c);
                if str_of(&after.call(&c)["kind"]) == "login" {
                    assert!(out.is_none(), "{c}: {out:?}");
                } else {
                    let out = self.ended(&c, out);
                    assert!(matches!(out, Outcome::Challenge(Err(AccessError::Throttled))), "{c}: {out:?}");
                    assert_eq!(after.shown(&c), "throttled");
                }
            }
            "loginPark" => {
                let c = client();
                let out = self.turn(&c);
                let pending = self.device(&c).login.take().unwrap();
                match self.ended(&c, out) {
                    Outcome::Challenge(Ok(challenge)) => match device().finish_login(pending, &challenge.response) {
                        Ok((ke3, _)) => {
                            assert_eq!(str_of(&after.client(&c)["pc"]), "ke2", "{c}: a KE3 the model has not");
                            self.device(&c).ke3 = Some((challenge.handle, ke3));
                        }
                        Err(_) => assert_eq!(after.shown(&c), "wrongPassword", "{c}: no KE3"),
                    },
                    Outcome::Challenge(Err(AccessError::StorageFull)) => assert_eq!(after.shown(&c), "full"),
                    other => panic!("{c}: {other:?}"),
                }
            }
            "finishTake" => {
                let c = client();
                let (handle, ke3) = self.device(&c).ke3.take().unwrap();
                let future = relay_call!(world, self.gate(&c), limit, |relay| Outcome::Signed(
                    relay.finish_login(&handle, &ke3).await
                ));
                let out = self.start(&c, future);
                self.finishing(&c, out, before, after);
            }
            "finishRecord" | "finishOpen" => {
                let c = client();
                let out = self.turn(&c);
                self.finishing(&c, out, before, after);
            }
            "signOut" => {
                let c = client();
                let session = self.token(&c);
                let future = relay_call!(world, self.gate(&c), limit, |relay| Outcome::Unit(
                    relay.sign_out(&session.token).await
                ));
                let out = self.start(&c, future);
                assert!(matches!(self.ended(&c, out), Outcome::Unit(Ok(()))));
                self.device(&c).token = None;
            }
            "signOutAll" | "closeAccount" => {
                let c = client();
                let session = self.token(&c);
                let everywhere = action == "signOutAll";
                let future = relay_call!(world, self.gate(&c), limit, |relay| Outcome::Unit(if everywhere {
                    relay.sign_out_everywhere(&session.token).await
                } else {
                    relay.close_account(&session.token).await
                }));
                let out = self.start(&c, future);
                match (self.ended(&c, out), after.shown(&c)) {
                    (Outcome::Unit(Ok(())), "signedOutEverywhere") => self.device(&c).token = None,
                    (Outcome::Unit(Ok(())), "closed") => {
                        self.device(&c).token = None;
                        self.device(&c).pass = None;
                    }
                    (Outcome::Unit(Err(AccessError::Unauthorized)), "unauthorized") => {}
                    (other, shown) => panic!("{c}: {other:?}, the model shows {shown}"),
                }
            }
            "steal" => {
                let victim = str_of(after.pick("v")).to_string();
                let stolen = self.token(&victim);
                self.device("m").token = Some(stolen);
            }
            "kStart" => {}
            "kRead" => {
                let c = client();
                let session = self.token(&c);
                let future = relay_call!(world, self.gate(&c), limit, |relay| Outcome::Snapshot(
                    relay.keyring(&session.token).await
                ));
                let out = self.start(&c, future);
                match self.ended(&c, out) {
                    Outcome::Snapshot(Ok(snapshot)) => {
                        let k = before.var("keyring");
                        assert_eq!(snapshot.version.0 as i64, int(&k["version"]), "{c}: keyring version");
                        let want =
                            (int(&k["version"]) > 0).then(|| keyring_bytes(&ints(&k["changes"]), int(&k["gen"])));
                        assert_eq!(snapshot.keyring, want, "{c}: keyring");
                        assert_ne!(after.shown(&c), "unauthorized");
                    }
                    Outcome::Snapshot(Err(AccessError::Unauthorized)) => assert_eq!(after.shown(&c), "unauthorized"),
                    other => panic!("{c}: {other:?}"),
                }
            }
            "kStore" => {
                let c = client();
                let session = self.token(&c);
                let s = before.client(&c);
                let mut changes = ints(&s["kchanges"]);
                changes.insert(int(&s["change"]));
                let keyring = keyring_bytes(&changes, int(&s["kgen"]) + 1);
                let expected = KeyringVersion(u64::try_from(int(&s["kver"])).unwrap());
                let future = relay_call!(world, self.gate(&c), limit, |relay| Outcome::Version(
                    relay.store_keyring(&session.token, &keyring, expected).await
                ));
                let out = self.start(&c, future);
                let after_c = after.client(&c);
                match self.ended(&c, out) {
                    Outcome::Version(Ok(version)) => {
                        assert_eq!(after.shown(&c), "saved");
                        assert_eq!(version.0 as i64, int(&after.var("keyring")["version"]));
                    }
                    Outcome::Version(Err(AccessError::Conflict)) => {
                        assert!(str_of(&after_c["pc"]) == "reading" || after.shown(&c) == "conflict", "{c}: conflict");
                    }
                    Outcome::Version(Err(AccessError::Unauthorized)) => assert_eq!(after.shown(&c), "unauthorized"),
                    other => panic!("{c}: {other:?}"),
                }
            }
            "purge" => {
                let gate = Rc::new(Cell::new(false));
                self.gates.insert("cron".into(), gate.clone());
                let future = relay_call!(world, gate, limit, |relay| Outcome::Purged(relay.purge_expired().await));
                let out = self.start("cron", future);
                assert!(matches!(self.ended("cron", out), Outcome::Purged(Ok(_))));
            }
            "tick" => {
                let d = int(after.pick("d"));
                self.world.clock.0.set(self.world.clock.0.get() + d);
            }
            "evict" => {
                self.world.scratch.replace(Scratch::default());
            }
            other => panic!("unknown action {other}"),
        }
    }

    /// A step of finish_login: it ends refused, ends signed in, or goes on.
    fn finishing(&mut self, c: &str, out: Option<Outcome>, before: &State<'_>, after: &State<'_>) {
        match (out, after.shown(c)) {
            (None, _) => assert_eq!(str_of(&after.call(c)["kind"]), "finish", "{c}: the model ended the login"),
            (Some(Outcome::Signed(Ok(session))), "signedIn") => {
                let sid = before.int("nextSid");
                assert_eq!(session.expires_at.0, BASE + int(&map_int(after.var("sessions"), sid)["expiresAt"]));
                self.sessions.insert(sid, session.clone());
                let device = self.device(c);
                device.token = Some(session.clone());
                device.pass = Some(session);
            }
            (Some(Outcome::Signed(Err(AccessError::NotAuthentic))), "notAuthentic") => {}
            (Some(other), shown) => panic!("{c}: {other:?}, the model shows {shown}"),
        }
    }

    fn check(&self, s: &State<'_>, step: usize) {
        let at = |what: &str| format!("step {step} ({}): {what}", s.action());
        let kv = &self.world.kv;
        let digest = keys().session_digest();

        let rec = s.int("rec");
        let filed = kv.get(&account_keys::account(&self.account)).unwrap().map(|b| AccountRecord::decode(&b).unwrap());
        assert_eq!(filed.map(|a| a.record), (rec != 0).then(|| self.records[&rec].clone()), "{}", at("account"));

        let k = s.var("keyring");
        let stored = kv.get(&account_keys::keyring(&self.account)).unwrap().map(|b| KeyringRecord::decode(&b).unwrap());
        let want = (int(&k["version"]) > 0)
            .then(|| (KeyringVersion(int(&k["version"]) as u64), keyring_bytes(&ints(&k["changes"]), int(&k["gen"]))));
        assert_eq!(stored.map(|r| (r.version, r.keyring)), want, "{}", at("keyring"));

        let model: BTreeMap<i64, i64> =
            entries(s.var("sessions")).iter().map(|p| (int(&p[0]), BASE + int(&p[1]["expiresAt"]))).collect();
        let filed_sessions = kv.0.borrow().iter().filter(|(key, _)| key.starts_with('s')).count();
        assert_eq!(filed_sessions, model.len(), "{}", at("sessions filed"));
        for (sid, expires_at) in &model {
            let session = &self.sessions[sid];
            let key = account_keys::session(&digest.digest(&session.token));
            let record = kv.get(&key).unwrap().map(|b| SessionRecord::decode(&b).unwrap());
            let record = record.unwrap_or_else(|| panic!("{}", at(&format!("session {sid} missing"))));
            assert_eq!((record.account, record.expires_at.0), (self.account, *expires_at), "{}", at("session"));
        }

        let m = s.var("mem");
        let used = |pool: &str| UNIT * int(map_get(&m["used"], &Value::String(pool.into())));
        let want = format!(
            "Scratch {{ logins: {}, counters: {}, units: ({}, {}, {}) }}",
            entries(&m["logins"]).len(),
            entries(&m["counters"]).len(),
            used("shared"),
            used("reg"),
            used("dev"),
        );
        assert_eq!(format!("{:?}", self.world.scratch.borrow()), want, "{}", at("memory"));
        assert_eq!(self.world.clock.0.get(), BASE + s.int("now"), "{}", at("clock"));
    }
}

fn replay(path: &Path) -> usize {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let trace: Value = serde_json::from_str(&text).expect("ITF JSON");
    let states: Vec<State<'_>> = trace["states"].as_array().expect("states").iter().map(State::new).collect();

    let world = World {
        kv: MemoryKv::default(),
        scratch: RefCell::new(Scratch::default()),
        clock: ManualClock(Cell::new(BASE)),
    };
    let clients = ["d1", "d2", "b", "m"];
    let mut harness = Harness {
        world: &world,
        limit: LIMIT,
        account: keys().account_of(&name()),
        gates: clients.iter().map(|c| (c.to_string(), Rc::new(Cell::new(false)))).collect(),
        futures: HashMap::new(),
        devices: clients.iter().map(|c| (c.to_string(), Device::default())).collect(),
        records: HashMap::new(),
        sessions: HashMap::new(),
    };

    harness.check(&states[0], 0);
    for (n, pair) in states.windows(2).enumerate() {
        harness.step(&pair[0], &pair[1]);
        harness.check(&pair[1], n + 1);
    }
    states.len() - 1
}

#[test]
fn every_trace_of_the_accounts_model_replays_on_the_real_gatekeeper() {
    // MBT_TRACE=<path> replays one trace, to debug it.
    let traces = traces();
    if std::env::var_os("MBT_TRACE").is_none() {
        assert!(!traces.is_empty(), "no trace: run specs/gen_traces.sh");
    }
    for path in traces {
        let steps = replay(&path);
        println!("{}: {steps} steps replayed", path.display());
    }
}
