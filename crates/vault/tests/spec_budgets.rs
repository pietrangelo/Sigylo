//! `specs/daily_budgets.qnt` against the real ledger: every step writes
//! exactly the rows the model says, and the model's budgets keep the real
//! proportions. Its proofs hold only while they match.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::path::PathBuf;

use custody::{
    ChunkCount, ChunkIndex, ClaimDigest, CustodyError, DropId, GARBAGE_GRACE_SECONDS, Lifetime, MAX_CHUNK_LEN,
    MIN_PAYLOAD_LEN, ObjectName, RESERVATION_SECONDS, RecipientKeyBlob, Retention, RevocationDigest, UnixTime,
};
use vault::application::{Entry, NewRequest};
use vault::core::{DEPOSIT_WRITES_RESERVE, REQUEST_ROWS_PER_DAY};
use vault::{KeyValue, Ledger, STORING_WRITES_PER_DAY, Stored, TEARDOWN_WRITES_PER_DAY};

const BURN: Retention = Retention::BurnAfterReading;
const KEEP: Retention = Retention::UntilExpiry;

fn spec() -> String {
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../specs/daily_budgets.qnt");
    std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()))
}

/// Storage that counts the rows it writes. No step here fails halfway.
#[derive(Default)]
struct Rows {
    map: RefCell<BTreeMap<String, Vec<u8>>>,
    written: Cell<i64>,
}

impl KeyValue for &Rows {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CustodyError> {
        Ok(self.map.borrow().get(key).cloned())
    }

    fn put(&self, key: &str, value: &[u8]) -> Result<(), CustodyError> {
        self.written.set(self.written.get() + 1);
        self.map.borrow_mut().insert(key.to_string(), value.to_vec());
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), CustodyError> {
        self.written.set(self.written.get() + 1);
        self.map.borrow_mut().remove(key);
        Ok(())
    }

    fn range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<(String, Vec<u8>)>, CustodyError> {
        let map = self.map.borrow();
        let range = map.range::<str, _>((Bound::Included(start), Bound::Excluded(end)));
        Ok(range.take(limit).map(|(k, v)| (k.clone(), v.clone())).collect())
    }

    fn atomically<T>(&self, step: impl FnOnce() -> Result<T, CustodyError>) -> Result<T, CustodyError> {
        step()
    }
}

/// The ledger, a clock and fresh names.
struct Desk<'a> {
    rows: &'a Rows,
    ledger: Ledger<&'a Rows>,
    now: Cell<i64>,
    names: Cell<u8>,
}

impl<'a> Desk<'a> {
    fn new(rows: &'a Rows) -> Self {
        Self { rows, ledger: Ledger::new(rows), now: Cell::new(1_800_000_000), names: Cell::new(0) }
    }

    fn now(&self) -> UnixTime {
        UnixTime(self.now.get())
    }

    fn name(&self) -> [u8; 16] {
        self.names.set(self.names.get() + 1);
        [self.names.get(); 16]
    }

    fn object(&self) -> ObjectName {
        ObjectName::from_array(self.name())
    }

    fn id(&self) -> DropId {
        DropId::from_slice(&self.name()).unwrap()
    }

    /// The rows `step` writes, and what it answers.
    fn count<T>(&self, step: impl FnOnce() -> Result<T, CustodyError>) -> (i64, T) {
        let before = self.rows.written.get();
        let out = step().unwrap();
        (self.rows.written.get() - before, out)
    }

    fn entry(&self, id: DropId, retention: Retention, lifetime: Lifetime, chunks: Option<u16>) -> (i64, Entry) {
        let payload = Stored { object: self.object(), len: MIN_PAYLOAD_LEN as u32 };
        let (rows, ()) = self.count(|| self.ledger.reserve_payload(self.now(), payload));
        let chunks = chunks.map(|n| ChunkCount::new(n).unwrap());
        let revocation = Some(RevocationDigest::from_array([1; 32]));
        (rows, Entry { id, payload, retention, lifetime, revocation, chunks })
    }

    fn deposit(&self, retention: Retention, lifetime: Lifetime, chunks: Option<u16>) -> Entry {
        let (_, entry) = self.entry(self.id(), retention, lifetime, chunks);
        self.ledger.deposit(self.now(), &entry).unwrap();
        entry
    }

    /// Rows of reserving and of recording one full chunk.
    fn chunk(&self, id: &DropId, index: u16) -> (i64, i64) {
        let (at, object, len) = (ChunkIndex::new(index).unwrap(), self.object(), MAX_CHUNK_LEN as u32);
        let (reserve, taken) = self.count(|| self.ledger.reserve_chunk(self.now(), id, at, &object, len));
        assert!(taken);
        let (record, taken) = self.count(|| self.ledger.put_chunk(self.now(), id, at, &object, len));
        assert!(taken);
        (reserve, record)
    }

    fn claim(&self, file: &Entry) -> i64 {
        let claim = ClaimDigest::from_array([2; 32]);
        let (rows, opened) = self.count(|| self.ledger.commit_open(self.now(), &file.id, &file.payload.object, &claim));
        assert!(opened.unwrap().burned);
        rows
    }
}

#[test]
fn every_ledger_step_writes_the_rows_the_model_says() {
    let model: HashMap<String, i64> = spec()
        .lines()
        .filter_map(|line| line.trim().strip_prefix("pure val ")?.split_once('='))
        .filter_map(|(name, value)| Some((name.trim().to_string(), value.trim().parse().ok()?)))
        .collect();
    let rows = |name: &str| *model.get(name).unwrap_or_else(|| panic!("{name} in specs/daily_budgets.qnt"));
    let (reserve, reindex, usage) = (rows("ROWS_RESERVE"), rows("ROWS_REINDEX"), rows("ROWS_USAGE"));
    let (remove, garbage) = (rows("ROWS_REMOVE"), rows("ROWS_GARBAGE"));

    let store = Rows::default();
    let d = Desk::new(&store);
    let long = Lifetime::ONE_DAY;

    // A plain secret, burned; another, revoked.
    let (wrote, entry) = d.entry(d.id(), BURN, long, None);
    assert_eq!(wrote, reserve);
    assert_eq!(d.count(|| d.ledger.deposit(d.now(), &entry)).0, rows("ROWS_DEPOSIT"));
    assert_eq!(d.claim(&entry), remove + garbage + usage);
    let entry = d.deposit(KEEP, long, None);
    let digest = RevocationDigest::from_array([1; 32]);
    assert_eq!(d.count(|| d.ledger.revoke(d.now(), &entry.id, &digest)).0, remove + garbage + usage);

    // A request and its answer.
    let request = NewRequest {
        id: d.id(),
        inbox: d.id(),
        recipient_key: RecipientKeyBlob::new(vec![7; RecipientKeyBlob::LEN]).unwrap(),
        lifetime: Lifetime::ONE_DAY,
    };
    assert_eq!(d.count(|| d.ledger.post_request(d.now(), &request)).0, rows("ROWS_REQUEST"));
    let (_, answer) = d.entry(request.id, KEEP, long, None);
    let (wrote, receipt) = d.count(|| d.ledger.answer_request(d.now(), &answer));
    assert!(receipt.is_some());
    assert_eq!(wrote, rows("ROWS_ANSWER"));

    // Files: completing one moves its expiry unless it was ending within the
    // incomplete-file window, claiming one unless within the claim window.
    for (lifetime, completes, claims) in
        [(Lifetime::MIN, 0, 0), (Lifetime::ONE_HOUR, reindex, 0), (Lifetime::ONE_DAY, reindex, reindex)]
    {
        let file = d.deposit(BURN, lifetime, Some(2));
        assert_eq!(d.chunk(&file.id, 0), (reserve, rows("ROWS_CHUNK")));
        assert_eq!(d.chunk(&file.id, 1), (reserve, rows("ROWS_CHUNK") + completes));
        assert_eq!(d.claim(&file), rows("ROWS_CLAIM") + claims);
        let burn = |index| {
            let (at, claim) = (ChunkIndex::new(index).unwrap(), ClaimDigest::from_array([2; 32]));
            d.count(|| d.ledger.burn_chunk(d.now(), &file.id, at, &claim))
        };
        assert_eq!(burn(0), (rows("ROWS_BURN_CHUNK"), true));
        assert_eq!(burn(1), (2 * garbage + remove + usage, true));
    }

    // Everything so far leaves, then a purge and a collection of known size.
    d.now.set(d.now.get() + i64::from(Lifetime::MAX.seconds()));
    d.ledger.purge_batch(d.now()).unwrap();
    d.now.set(d.now.get() + i64::from(GARBAGE_GRACE_SECONDS + RESERVATION_SECONDS));
    let due = d.ledger.garbage(d.now(), 1000).unwrap();
    let (wrote, ()) = d.count(|| d.ledger.forget_garbage(d.now(), &due));
    assert_eq!(wrote, due.len() as i64 * garbage + usage);
    let file = d.deposit(KEEP, Lifetime::MIN, Some(2));
    d.chunk(&file.id, 0);
    d.ledger.post_request(d.now(), &NewRequest { lifetime: Lifetime::MIN, ..request }).unwrap();
    d.now.set(d.now.get() + i64::from(Lifetime::MIN.seconds()));
    let (wrote, swept) = d.count(|| d.ledger.purge_batch(d.now()));
    assert_eq!((swept.gone, swept.set_aside), (2, 0));
    assert_eq!(wrote, (remove + 2 * garbage) + remove + usage, "a file with one chunk in, and a request");
}

#[test]
fn the_model_budgets_keep_the_real_proportions() {
    let spec = spec();
    let main = spec.split("module daily_budgets_main").nth(1).expect("the main instance");
    let value = |name: &str| -> u32 {
        let rest = main.split(&format!("{name} = ")).nth(1).unwrap_or_else(|| panic!("{name} in daily_budgets_main"));
        rest.split(',').next().unwrap().trim().parse().unwrap()
    };
    let scale = STORING_WRITES_PER_DAY / value("STORING");
    assert_eq!(value("STORING") * scale, STORING_WRITES_PER_DAY);
    assert_eq!(value("RESERVE") * scale, DEPOSIT_WRITES_RESERVE);
    assert_eq!(value("REQUESTS") * scale, REQUEST_ROWS_PER_DAY);
    assert_eq!(value("TEARDOWN") * scale, TEARDOWN_WRITES_PER_DAY);
}
