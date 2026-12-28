//! The vault against the Custody contract, through the same path the relay
//! takes: a custodian, a remote vault, the wire, and the vault in its
//! Durable Object.

use custody::{
    Answer, ChunkCount, ChunkIndex, Custodian, CustodyError, DropId, GARBAGE_GRACE_SECONDS, Lifetime, MAX_CHUNK_LEN,
    MIN_CHUNK_LEN, MIN_PAYLOAD_LEN, ObjectName, RESERVATION_SECONDS, RecipientKeyBlob, Request, Retention,
    RevocationToken, SealedChunk, SealedPayload, UnixTime, Vault,
};

use super::Clock;
use super::fakes::{Loopback, ManualClock, MemoryBucket, MemoryKv, SequentialIds, ToyDigest, block_on};
use super::{LedgerVault, RemoteVault};
use crate::core::{
    DEPOSIT_RECORD_RESERVE, DEPOSIT_WRITES_RESERVE, ENVELOPE_BYTES_RESERVE, INCOMPLETE_FILE_SECONDS,
    OBJECT_BYTES_CEILING, PURGE_BATCH, RECORD_CEILING, REQUEST_RECORD_CEILING, REQUEST_ROWS_PER_DAY,
    STORING_WRITES_PER_DAY, TEARDOWN_WRITES_PER_DAY, Usage, keys,
};

#[derive(Debug, Default)]
struct World {
    kv: MemoryKv,
    bucket: MemoryBucket,
    clock: ManualClock,
    ids: SequentialIds,
}

type Inner<'a> = LedgerVault<&'a MemoryKv, &'a MemoryBucket, &'a SequentialIds, &'a ManualClock>;
type Relay<'a> = Custodian<RemoteVault<Loopback<Inner<'a>>>, &'a MemoryBucket, ToyDigest, &'a SequentialIds>;

impl World {
    fn vault(&self) -> Inner<'_> {
        LedgerVault::new(&self.kv, &self.bucket, &self.ids, &self.clock)
    }

    fn relay(&self) -> Relay<'_> {
        Custodian::new(RemoteVault::new(Loopback::new(self.vault())), &self.bucket, ToyDigest, &self.ids)
    }

    fn usage(&self) -> Usage {
        self.vault().ledger().usage_now(self.clock.now()).unwrap()
    }

    fn advance(&self, seconds: u32) {
        self.clock.advance(i64::from(seconds));
    }

    /// Everything that went has left the bucket and the records, and the
    /// counters are back to zero: nothing leaks.
    fn assert_empty(&self) {
        let relay = self.relay();
        self.advance(Lifetime::MAX.seconds() + RESERVATION_SECONDS);
        block_on(relay.purge_expired()).unwrap();
        self.advance(GARBAGE_GRACE_SECONDS);
        block_on(relay.collect_garbage(|| true)).unwrap();
        assert_eq!(self.bucket.len(), 0, "objects left in the bucket");
        let records: Vec<String> = self.kv.keys().into_iter().filter(|k| k != keys::USAGE).collect();
        assert_eq!(records, Vec::<String>::new(), "records left");
        let usage = self.usage();
        assert_eq!((usage.object_bytes, usage.records, usage.requests), (0, 0, 0));
    }
}

fn sealed(tag: u8) -> SealedPayload {
    let mut bytes = vec![0xA0; MIN_PAYLOAD_LEN + 10];
    bytes[0] = tag;
    SealedPayload::new(bytes).unwrap()
}

fn chunk(tag: u8, len: usize) -> SealedChunk {
    let mut bytes = vec![0xC0; len];
    bytes[0] = tag;
    SealedChunk::new(bytes).unwrap()
}

fn token(n: u8) -> RevocationToken {
    RevocationToken::from_slice(&[n; 32]).unwrap()
}

fn at(index: u16) -> ChunkIndex {
    ChunkIndex::new(index).unwrap()
}

fn key() -> RecipientKeyBlob {
    RecipientKeyBlob::new(vec![7; RecipientKeyBlob::LEN]).unwrap()
}

const BURN: Retention = Retention::BurnAfterReading;
const KEEP: Retention = Retention::UntilExpiry;

/// A file of three chunks, the last one short, all uploaded.
fn deposit_file(relay: &Relay<'_>, retention: Retention) -> DropId {
    let count = ChunkCount::new(3).unwrap();
    let id = block_on(relay.deposit_file(sealed(1), count, retention, Lifetime::ONE_DAY, Some(&token(1)))).unwrap().id;
    for (i, c) in [chunk(10, MAX_CHUNK_LEN), chunk(11, MAX_CHUNK_LEN), chunk(12, MIN_CHUNK_LEN)].into_iter().enumerate()
    {
        block_on(relay.put_chunk(&id, at(i as u16), c)).unwrap();
    }
    id
}

mod secrets {
    use super::*;

    #[test]
    fn burn_after_reading_opens_once_and_leaves_no_trace() {
        let w = World::default();
        let relay = w.relay();
        let id = block_on(relay.deposit(sealed(1), BURN, Lifetime::ONE_HOUR, None)).unwrap().id;
        assert!(w.bucket.holds(sealed(1).as_bytes()));
        let opened = block_on(relay.open(&id)).unwrap();
        assert_eq!((opened.payload, opened.burned, opened.chunks, opened.claim), (sealed(1), true, None, None));
        assert_eq!(block_on(relay.open(&id)), Err(CustodyError::NotFound));
        // The payload left the bucket with the burn, not at the next collection.
        assert!(!w.bucket.holds(sealed(1).as_bytes()));
        w.assert_empty();
    }

    #[test]
    fn until_expiry_opens_until_the_vault_clock_says_otherwise() {
        let w = World::default();
        let relay = w.relay();
        let receipt = block_on(relay.deposit(sealed(1), KEEP, Lifetime::ONE_HOUR, None)).unwrap();
        assert_eq!(receipt.expires_at, UnixTime(w.clock.0.get() + 3600));
        for _ in 0..3 {
            assert!(!block_on(relay.open(&receipt.id)).unwrap().burned);
        }
        w.advance(3599);
        assert!(block_on(relay.open(&receipt.id)).is_ok());
        w.advance(1);
        assert_eq!(block_on(relay.open(&receipt.id)), Err(CustodyError::NotFound));
        w.assert_empty();
    }

    #[test]
    fn revocation_needs_the_right_token_and_deletes_at_once() {
        let w = World::default();
        let relay = w.relay();
        let id = block_on(relay.deposit(sealed(1), KEEP, Lifetime::ONE_DAY, Some(&token(1)))).unwrap().id;
        assert_eq!(block_on(relay.revoke(&id, &token(2))), Err(CustodyError::NotFound));
        assert!(block_on(relay.open(&id)).is_ok());
        block_on(relay.revoke(&id, &token(1))).unwrap();
        assert_eq!(block_on(relay.open(&id)), Err(CustodyError::NotFound));
        assert_eq!(block_on(relay.revoke(&id, &token(1))), Err(CustodyError::NotFound));
        assert_eq!(w.bucket.len(), 0);
        w.assert_empty();
    }

    #[test]
    fn the_vault_keeps_only_a_digest_of_the_revocation_token() {
        let w = World::default();
        block_on(w.relay().deposit(sealed(1), KEEP, Lifetime::ONE_DAY, Some(&token(0x77)))).unwrap();
        assert!(w.kv.snapshot().values().all(|v| !v.windows(32).any(|win| win == [0x77; 32])));
    }

    #[test]
    fn requests_are_answered_into_their_private_inbox_once() {
        let w = World::default();
        let relay = w.relay();
        let posted = block_on(relay.post_request(key(), Lifetime::ONE_DAY)).unwrap();
        assert_ne!(posted.id, posted.inbox);
        assert_eq!(block_on(relay.fetch_request(&posted.id)).unwrap().recipient_key, key());
        let answer = Answer { payload: sealed(2), retention: BURN, lifetime: Lifetime::ONE_HOUR, chunks: None };
        let receipt = block_on(relay.answer_request(posted.id, answer.clone())).unwrap();
        assert_eq!(receipt.id, posted.inbox);
        // The request is used up, and its public id opens nothing.
        assert_eq!(block_on(relay.fetch_request(&posted.id)), Err(CustodyError::NotFound));
        assert_eq!(block_on(relay.answer_request(posted.id, answer)), Err(CustodyError::NotFound));
        assert_eq!(block_on(relay.open(&posted.id)), Err(CustodyError::NotFound));
        assert_eq!(block_on(relay.open(&posted.inbox)).unwrap().payload, sealed(2));
        // A refused answer leaves nothing in the bucket.
        assert_eq!(w.bucket.len(), 0);
        w.assert_empty();
    }

    #[test]
    fn an_expired_request_cannot_be_answered() {
        let w = World::default();
        let relay = w.relay();
        let posted = block_on(relay.post_request(key(), Lifetime::MIN)).unwrap();
        w.advance(Lifetime::MIN.seconds());
        let answer = Answer { payload: sealed(2), retention: BURN, lifetime: Lifetime::ONE_HOUR, chunks: None };
        assert_eq!(block_on(relay.answer_request(posted.id, answer)), Err(CustodyError::NotFound));
        assert_eq!(w.bucket.len(), 0);
        w.assert_empty();
    }

    #[test]
    fn purge_removes_what_expired_and_its_objects() {
        let w = World::default();
        let relay = w.relay();
        block_on(relay.deposit(sealed(1), KEEP, Lifetime::MIN, None)).unwrap();
        block_on(relay.post_request(key(), Lifetime::MIN)).unwrap();
        deposit_file(&relay, KEEP);
        assert_eq!(w.usage().records, 3);
        w.advance(Lifetime::MIN.seconds());
        assert_eq!(block_on(relay.purge_expired()).unwrap(), 2);
        w.advance(Lifetime::ONE_DAY.seconds());
        assert_eq!(block_on(relay.purge_expired()).unwrap(), 1);
        w.assert_empty();
    }
}

mod files {
    use super::*;

    #[test]
    fn a_burn_after_reading_file_goes_to_whoever_claims_it_one_chunk_at_a_time() {
        let w = World::default();
        let relay = w.relay();
        let id = deposit_file(&relay, BURN);
        let opened = block_on(relay.open(&id)).unwrap();
        assert_eq!((opened.burned, opened.chunks.map(|c| c.get())), (true, Some(3)));
        let claim = opened.claim.expect("the opener holds the claim");
        // Claimed: nobody opens it again, and its chunks need the claim.
        assert_eq!(block_on(relay.open(&id)), Err(CustodyError::NotFound));
        assert_eq!(block_on(relay.open_chunk(&id, at(0), None)), Err(CustodyError::NotFound));
        for (i, tag) in [10, 11, 12].into_iter().enumerate() {
            assert_eq!(block_on(relay.open_chunk(&id, at(i as u16), Some(&claim))).unwrap().as_bytes()[0], tag);
            assert_eq!(block_on(relay.open_chunk(&id, at(i as u16), Some(&claim))), Err(CustodyError::NotFound));
        }
        // The last chunk took the deposit, manifest included, with it.
        assert_eq!(w.usage().records, 1, "only the manifest waits in the garbage");
        w.assert_empty();
    }

    #[test]
    fn a_file_kept_until_expiry_opens_again_and_again() {
        let w = World::default();
        let relay = w.relay();
        let id = deposit_file(&relay, KEEP);
        for _ in 0..2 {
            let opened = block_on(relay.open(&id)).unwrap();
            assert_eq!((opened.burned, opened.claim), (false, None));
            assert_eq!(block_on(relay.open_chunk(&id, at(2), None)).unwrap(), chunk(12, MIN_CHUNK_LEN));
        }
        block_on(relay.revoke(&id, &token(1))).unwrap();
        assert_eq!(w.bucket.len(), 0, "revoking empties the bucket at once");
        w.assert_empty();
    }

    #[test]
    fn an_incomplete_file_cannot_be_opened_and_expires_soon() {
        let w = World::default();
        let relay = w.relay();
        let count = ChunkCount::new(2).unwrap();
        let receipt = block_on(relay.deposit_file(sealed(1), count, KEEP, Lifetime::ONE_DAY, None)).unwrap();
        // The receipt names the lifetime chosen; the last chunk restores it.
        assert_eq!(receipt.expires_at, UnixTime(w.clock.0.get() + i64::from(Lifetime::ONE_DAY.seconds())));
        block_on(relay.put_chunk(&receipt.id, at(0), chunk(1, MAX_CHUNK_LEN))).unwrap();
        assert_eq!(block_on(relay.open(&receipt.id)), Err(CustodyError::NotFound));
        assert_eq!(block_on(relay.open_chunk(&receipt.id, at(0), None)), Err(CustodyError::NotFound));
        w.advance(INCOMPLETE_FILE_SECONDS);
        assert_eq!(block_on(relay.put_chunk(&receipt.id, at(1), chunk(2, MIN_CHUNK_LEN))), Err(CustodyError::NotFound));
        w.assert_empty();
    }

    #[test]
    fn the_last_chunk_gives_the_file_its_lifetime() {
        let w = World::default();
        let relay = w.relay();
        let id = deposit_file(&relay, KEEP);
        w.advance(INCOMPLETE_FILE_SECONDS + 1);
        assert!(block_on(relay.open(&id)).is_ok());
        w.advance(Lifetime::ONE_DAY.seconds() - INCOMPLETE_FILE_SECONDS - 1);
        assert_eq!(block_on(relay.open(&id)), Err(CustodyError::NotFound));
        w.assert_empty();
    }

    #[test]
    fn chunks_go_in_once_where_they_fit_and_never_after_opening() {
        let w = World::default();
        let relay = w.relay();
        let count = ChunkCount::new(2).unwrap();
        let id = block_on(relay.deposit_file(sealed(1), count, BURN, Lifetime::ONE_DAY, None)).unwrap().id;
        let refused =
            |index: u16, c: SealedChunk| block_on(relay.put_chunk(&id, at(index), c)) == Err(CustodyError::NotFound);
        assert!(refused(0, chunk(1, MIN_CHUNK_LEN)), "short, and not the last");
        assert!(refused(2, chunk(1, MIN_CHUNK_LEN)), "past the count");
        block_on(relay.put_chunk(&id, at(0), chunk(1, MAX_CHUNK_LEN))).unwrap();
        assert!(refused(0, chunk(2, MAX_CHUNK_LEN)), "already in");
        block_on(relay.put_chunk(&id, at(1), chunk(3, MIN_CHUNK_LEN))).unwrap();
        block_on(relay.open(&id)).unwrap();
        assert!(refused(1, chunk(4, MIN_CHUNK_LEN)), "after opening");
        // Every refused chunk left the bucket: only the manifest and two chunks remain.
        assert_eq!(w.bucket.len(), 3);
        assert!(refused(0, chunk(1, MIN_CHUNK_LEN)));
        assert_eq!(
            block_on(relay.put_chunk(&DropId::from_slice(&[9; 16]).unwrap(), at(0), chunk(1, MAX_CHUNK_LEN))),
            Err(CustodyError::NotFound)
        );
    }

    #[test]
    fn a_file_answer_takes_its_chunks_in_the_inbox_only() {
        let w = World::default();
        let relay = w.relay();
        let posted = block_on(relay.post_request(key(), Lifetime::ONE_DAY)).unwrap();
        let answer = Answer {
            payload: sealed(2),
            retention: BURN,
            lifetime: Lifetime::ONE_HOUR,
            chunks: ChunkCount::new(1).ok(),
        };
        let receipt = block_on(relay.answer_request(posted.id, answer)).unwrap();
        assert_eq!(block_on(relay.put_chunk(&posted.id, at(0), chunk(5, MIN_CHUNK_LEN))), Err(CustodyError::NotFound));
        block_on(relay.put_chunk(&receipt.id, at(0), chunk(5, MIN_CHUNK_LEN))).unwrap();
        let opened = block_on(relay.open(&posted.inbox)).unwrap();
        let claim = opened.claim.unwrap();
        assert_eq!(block_on(relay.open_chunk(&posted.inbox, at(0), Some(&claim))).unwrap(), chunk(5, MIN_CHUNK_LEN));
        w.assert_empty();
    }

    #[test]
    fn an_abandoned_claim_lapses_within_the_hour() {
        let w = World::default();
        let relay = w.relay();
        let id = deposit_file(&relay, BURN);
        let claim = block_on(relay.open(&id)).unwrap().claim.unwrap();
        block_on(relay.open_chunk(&id, at(0), Some(&claim))).unwrap();
        w.advance(custody::CLAIM_WINDOW_SECONDS);
        assert_eq!(block_on(relay.open_chunk(&id, at(1), Some(&claim))), Err(CustodyError::NotFound));
        w.assert_empty();
    }
}

mod garbage {
    use super::*;

    #[test]
    fn a_reservation_never_recorded_is_collected_and_a_stale_one_cannot_be_recorded() {
        let w = World::default();
        let vault = w.vault();
        let count = ChunkCount::new(1).unwrap();
        let id = block_on(w.relay().deposit_file(sealed(1), count, KEEP, Lifetime::ONE_DAY, None)).unwrap().id;
        let object = ObjectName::from_array([0x0B; 16]);
        let len = MIN_CHUNK_LEN as u32;
        assert!(block_on(vault.reserve_chunk(&id, at(0), &object, len)).unwrap());
        w.advance(custody::RESERVATION_FRESH_SECONDS);
        assert!(!block_on(vault.put_chunk(&id, at(0), &object, len)).unwrap(), "stale");
        assert!(block_on(vault.garbage(10)).unwrap().is_empty(), "not due yet");
        w.advance(RESERVATION_SECONDS - custody::RESERVATION_FRESH_SECONDS);
        assert_eq!(block_on(vault.garbage(10)).unwrap(), vec![object]);
        block_on(vault.forget_garbage(&[object])).unwrap();
        assert!(block_on(vault.garbage(10)).unwrap().is_empty());
    }

    #[test]
    fn a_recorded_chunk_must_match_its_reservation() {
        let w = World::default();
        let vault = w.vault();
        let count = ChunkCount::new(2).unwrap();
        let id = block_on(w.relay().deposit_file(sealed(1), count, KEEP, Lifetime::ONE_DAY, None)).unwrap().id;
        let object = ObjectName::from_array([0x0B; 16]);
        let len = MAX_CHUNK_LEN as u32;
        assert!(block_on(vault.reserve_chunk(&id, at(0), &object, len)).unwrap());
        assert!(!block_on(vault.put_chunk(&id, at(0), &object, len - 1)).unwrap(), "another size");
        let odd = ObjectName::from_array([0x0C; 16]);
        assert!(!block_on(vault.reserve_chunk(&id, at(1), &odd, 300)).unwrap(), "no sealer makes 300 bytes");
        assert!(!block_on(vault.put_chunk(&id, at(0), &ObjectName::from_array([1; 16]), len)).unwrap(), "unreserved");
        assert!(block_on(vault.put_chunk(&id, at(1), &object, len)).unwrap(), "any free slot of its size");
        assert!(!block_on(vault.put_chunk(&id, at(0), &object, len)).unwrap(), "a reservation records once");
    }

    #[test]
    fn a_failing_bucket_loses_track_of_nothing() {
        let w = World::default();
        let relay = w.relay();
        let id = block_on(relay.deposit(sealed(1), BURN, Lifetime::ONE_HOUR, None)).unwrap().id;
        w.bucket.fail_deletes.set(true);
        assert_eq!(block_on(relay.open(&id)).unwrap().payload, sealed(1));
        assert_eq!(w.bucket.len(), 1, "the delete failed");
        w.advance(GARBAGE_GRACE_SECONDS);
        assert!(block_on(relay.collect_garbage(|| true)).is_err());
        w.bucket.fail_deletes.set(false);
        assert_eq!(block_on(relay.collect_garbage(|| true)).unwrap(), 1);
        w.assert_empty();
    }

    #[test]
    fn a_failing_bucket_burns_nothing() {
        let w = World::default();
        let relay = w.relay();
        let id = block_on(relay.deposit(sealed(1), BURN, Lifetime::ONE_HOUR, None)).unwrap().id;
        w.bucket.fail_reads.set(true);
        assert!(block_on(relay.open(&id)).is_err());
        w.bucket.fail_reads.set(false);
        assert_eq!(block_on(relay.open(&id)).unwrap().payload, sealed(1));
    }

    #[test]
    fn a_payload_the_bucket_refused_is_never_recorded() {
        let w = World::default();
        let relay = w.relay();
        w.bucket.fail.set(true);
        assert_eq!(
            block_on(relay.deposit(sealed(1), BURN, Lifetime::ONE_HOUR, None)),
            Err(CustodyError::VaultUnavailable)
        );
        w.bucket.fail.set(false);
        w.assert_empty();
    }
}

mod ceilings {
    use super::*;

    /// Fills the counters as if the vault held that much.
    fn pretend(w: &World, usage: Usage) {
        w.kv.tamper(keys::USAGE, Usage { day: w.usage().day, ..usage }.encode());
    }

    #[test]
    fn a_full_object_store_refuses_new_things_and_still_opens_old_ones() {
        let w = World::default();
        let relay = w.relay();
        let id = block_on(relay.deposit(sealed(1), KEEP, Lifetime::ONE_DAY, Some(&token(1)))).unwrap().id;
        let posted = block_on(relay.post_request(key(), Lifetime::ONE_DAY)).unwrap();
        let file = {
            let count = ChunkCount::new(1).unwrap();
            block_on(relay.deposit_file(sealed(3), count, KEEP, Lifetime::ONE_DAY, None)).unwrap().id
        };
        let held = w.usage();
        pretend(&w, Usage { object_bytes: OBJECT_BYTES_CEILING - 10, ..held });
        let before = w.kv.snapshot();
        let objects = w.bucket.len();
        assert_eq!(block_on(relay.deposit(sealed(2), KEEP, Lifetime::ONE_DAY, None)), Err(CustodyError::StorageFull));
        let answer = Answer { payload: sealed(2), retention: BURN, lifetime: Lifetime::ONE_HOUR, chunks: None };
        assert_eq!(block_on(relay.answer_request(posted.id, answer)), Err(CustodyError::StorageFull));
        assert_eq!(block_on(relay.put_chunk(&file, at(0), chunk(1, MIN_CHUNK_LEN))), Err(CustodyError::StorageFull));
        // Nothing changed, and nothing was written to the bucket first.
        assert_eq!(w.kv.snapshot(), before);
        assert_eq!(w.bucket.len(), objects);
        // Opening, fetching and revoking still work.
        assert!(block_on(relay.open(&id)).is_ok());
        assert!(block_on(relay.fetch_request(&posted.id)).is_ok());
        block_on(relay.revoke(&id, &token(1))).unwrap();
    }

    #[test]
    fn requests_count_against_the_record_ceiling() {
        let w = World::default();
        let relay = w.relay();
        pretend(&w, Usage { records: RECORD_CEILING, ..w.usage() });
        assert_eq!(block_on(relay.post_request(key(), Lifetime::ONE_DAY)), Err(CustodyError::StorageFull));
    }

    #[test]
    fn what_expired_makes_room_before_anything_is_refused() {
        let w = World::default();
        let relay = w.relay();
        let old = block_on(relay.deposit(sealed(1), KEEP, Lifetime::MIN, None)).unwrap().id;
        let held = w.usage();
        // Room for the new payload only once the old one is gone.
        let len = sealed(2).as_bytes().len() as u64;
        pretend(&w, Usage { object_bytes: OBJECT_BYTES_CEILING - len + held.object_bytes, ..held });
        w.advance(Lifetime::MIN.seconds());
        // The expired deposit goes (to the garbage, still counted) but is no room yet...
        assert_eq!(block_on(relay.deposit(sealed(2), KEEP, Lifetime::ONE_DAY, None)), Err(CustodyError::StorageFull));
        assert_eq!(block_on(relay.open(&old)), Err(CustodyError::NotFound));
        assert!(w.kv.get_record(&keys::deposit(&old)).is_none(), "purged, and the purge stays");
        // ...until the collector deletes its object.
        w.advance(GARBAGE_GRACE_SECONDS);
        block_on(relay.collect_garbage(|| true)).unwrap();
        assert!(block_on(relay.deposit(sealed(2), KEEP, Lifetime::ONE_DAY, None)).is_ok());
    }

    #[test]
    fn a_day_of_writes_stops_storing_but_not_opening_until_the_next_day() {
        let w = World::default();
        let relay = w.relay();
        let id = block_on(relay.deposit(sealed(1), BURN, Lifetime::ONE_DAY, None)).unwrap().id;
        pretend(&w, Usage { storing_writes: STORING_WRITES_PER_DAY, ..w.usage() });
        assert_eq!(block_on(relay.deposit(sealed(2), KEEP, Lifetime::ONE_DAY, None)), Err(CustodyError::StorageFull));
        assert_eq!(block_on(relay.post_request(key(), Lifetime::ONE_DAY)), Err(CustodyError::StorageFull));
        assert_eq!(block_on(relay.open(&id)).unwrap().payload, sealed(1));
        let midnight = 86_400 - w.clock.0.get().rem_euclid(86_400);
        w.clock.advance(midnight);
        assert!(block_on(relay.deposit(sealed(2), KEEP, Lifetime::ONE_DAY, None)).is_ok());
    }

    #[test]
    fn writes_are_counted_as_they_happen() {
        let w = World::default();
        let relay = w.relay();
        let start = w.kv.writes.get();
        block_on(relay.deposit(sealed(1), BURN, Lifetime::ONE_DAY, None)).unwrap();
        let id = block_on(relay.deposit(sealed(2), BURN, Lifetime::ONE_DAY, None)).unwrap().id;
        block_on(relay.open(&id)).unwrap();
        assert_eq!(u64::from(w.usage().writes), w.kv.writes.get() - start);
    }

    #[test]
    fn only_what_stores_counts_as_storing() {
        let w = World::default();
        let relay = w.relay();
        let start = w.kv.writes.get();
        let burned = block_on(relay.deposit(sealed(1), BURN, Lifetime::ONE_DAY, None)).unwrap().id;
        let revoked = block_on(relay.deposit(sealed(2), KEEP, Lifetime::ONE_DAY, Some(&token(1)))).unwrap().id;
        block_on(relay.post_request(key(), Lifetime::MIN)).unwrap();
        deposit_file(&relay, KEEP);
        let stored = w.usage();
        assert_eq!(u64::from(stored.storing_writes), w.kv.writes.get() - start);
        assert_eq!(stored.writes, stored.storing_writes);
        block_on(relay.open(&burned)).unwrap();
        block_on(relay.revoke(&revoked, &token(1))).unwrap();
        w.advance(Lifetime::MIN.seconds() + GARBAGE_GRACE_SECONDS);
        assert_eq!(block_on(relay.purge_expired()).unwrap(), 1, "the request");
        block_on(relay.collect_garbage(|| true)).unwrap();
        let undone = w.usage();
        assert_eq!(undone.storing_writes, stored.storing_writes);
        assert_eq!(u64::from(undone.writes), w.kv.writes.get() - start);
        assert!(undone.writes > stored.writes);
    }

    #[test]
    fn cleaning_up_never_refuses_a_secret() {
        // Chunks and requests stop at four fifths of the day's storing, and
        // the last fifth is for envelopes: the rows it takes to clean up
        // what the flood stored must not eat it.
        let w = World::default();
        let relay = w.relay();
        for _ in 0..40 {
            block_on(relay.post_request(key(), Lifetime::MIN)).unwrap();
        }
        let posted = block_on(relay.post_request(key(), Lifetime::ONE_DAY)).unwrap().id;
        // The flood spent all but the last row it may, twice over with what
        // was opened, burned and cleaned up today.
        let cheap = STORING_WRITES_PER_DAY - DEPOSIT_WRITES_RESERVE;
        pretend(&w, Usage { storing_writes: cheap, writes: STORING_WRITES_PER_DAY - 40, ..w.usage() });
        w.advance(Lifetime::MIN.seconds());
        assert_eq!(block_on(relay.purge_expired()).unwrap(), 40);
        assert!(w.usage().writes > STORING_WRITES_PER_DAY);
        assert_eq!(block_on(relay.post_request(key(), Lifetime::ONE_DAY)), Err(CustodyError::StorageFull));
        envelopes_still_go_in(&relay, posted);
    }

    #[test]
    fn past_the_teardown_budget_cleaning_waits_for_tomorrow_and_opening_still_works() {
        let w = World::default();
        let relay = w.relay();
        let id = block_on(relay.deposit(sealed(1), BURN, Lifetime::ONE_DAY, None)).unwrap().id;
        block_on(relay.deposit(sealed(2), KEEP, Lifetime::MIN, None)).unwrap();
        w.advance(Lifetime::MIN.seconds());
        let stored = w.usage().storing_writes;
        pretend(&w, Usage { writes: stored + TEARDOWN_WRITES_PER_DAY, ..w.usage() });
        let before = w.kv.writes.get();
        assert_eq!(block_on(relay.purge_expired()).unwrap(), 0);
        w.advance(GARBAGE_GRACE_SECONDS);
        block_on(relay.collect_garbage(|| true)).unwrap();
        assert_eq!(w.kv.writes.get(), before, "a flood of expiries must not eat the writes opening needs");
        assert_eq!(block_on(relay.open(&id)).unwrap().payload, sealed(1));
        w.clock.advance(86_400 - w.clock.0.get().rem_euclid(86_400));
        w.assert_empty();
    }

    #[test]
    fn a_full_day_of_storing_leaves_cleaning_up_a_budget_of_its_own() {
        let w = World::default();
        let relay = w.relay();
        block_on(relay.deposit(sealed(1), KEEP, Lifetime::MIN, None)).unwrap();
        w.advance(Lifetime::MIN.seconds());
        let full = STORING_WRITES_PER_DAY;
        pretend(&w, Usage { storing_writes: full, writes: full + TEARDOWN_WRITES_PER_DAY - 1, ..w.usage() });
        assert_eq!(block_on(relay.purge_expired()).unwrap(), 1);
    }

    #[test]
    fn a_payload_that_was_never_filed_still_counts_and_is_collected() {
        let w = World::default();
        let relay = w.relay();
        // The reservation's three writes pass; the step that files the deposit fails.
        w.kv.fail_write.set(4);
        w.bucket.fail_deletes.set(true);
        assert_eq!(
            block_on(relay.deposit(sealed(1), BURN, Lifetime::ONE_HOUR, None)),
            Err(CustodyError::VaultUnavailable)
        );
        assert_eq!(w.bucket.len(), 1);
        assert!(w.usage().object_bytes > 0, "its bytes count against the ceiling while it waits");
        w.bucket.fail_deletes.set(false);
        w.assert_empty();
    }
    // ---- per-class limits: one class cannot starve the others ----------

    fn answer() -> Answer {
        Answer { payload: sealed(2), retention: BURN, lifetime: Lifetime::ONE_HOUR, chunks: None }
    }

    /// A file of one short chunk, its chunk not yet uploaded.
    fn pending_file(relay: &Relay<'_>) -> DropId {
        let count = ChunkCount::new(1).unwrap();
        block_on(relay.deposit_file(sealed(3), count, KEEP, Lifetime::ONE_DAY, None)).unwrap().id
    }

    /// Plain secrets and answers to requests already posted still go in.
    fn envelopes_still_go_in(relay: &Relay<'_>, posted: DropId) {
        assert!(block_on(relay.deposit(sealed(4), KEEP, Lifetime::ONE_DAY, None)).is_ok(), "a plain deposit");
        assert!(block_on(relay.answer_request(posted, answer())).is_ok(), "an answer");
    }

    #[test]
    fn a_day_of_request_rows_stops_requests_only_until_the_next_day() {
        let w = World::default();
        let relay = w.relay();
        let posted = block_on(relay.post_request(key(), Lifetime::ONE_DAY)).unwrap().id;
        pretend(&w, Usage { request_writes: REQUEST_ROWS_PER_DAY, ..w.usage() });
        let before = w.kv.snapshot();
        assert_eq!(block_on(relay.post_request(key(), Lifetime::ONE_DAY)), Err(CustodyError::StorageFull));
        assert_eq!(w.kv.snapshot(), before, "a refused request writes nothing");
        envelopes_still_go_in(&relay, posted);
        w.clock.advance(86_400 - w.clock.0.get().rem_euclid(86_400));
        assert_eq!(w.usage().request_writes, 0);
        assert!(block_on(relay.post_request(key(), Lifetime::ONE_DAY)).is_ok());
    }

    #[test]
    fn request_rows_are_counted_as_they_happen_and_only_for_requests() {
        let w = World::default();
        let relay = w.relay();
        let start = w.kv.writes.get();
        block_on(relay.post_request(key(), Lifetime::ONE_DAY)).unwrap();
        block_on(relay.post_request(key(), Lifetime::ONE_DAY)).unwrap();
        let requested = w.kv.writes.get() - start;
        assert_eq!(u64::from(w.usage().request_writes), requested);
        block_on(relay.deposit(sealed(1), KEEP, Lifetime::ONE_DAY, None)).unwrap();
        assert_eq!(u64::from(w.usage().request_writes), requested, "a deposit spends no request rows");
        assert_eq!(w.usage().requests, 2);
    }

    #[test]
    fn a_full_request_ceiling_stops_requests_only_and_an_answer_frees_a_place() {
        let w = World::default();
        let relay = w.relay();
        let posted = block_on(relay.post_request(key(), Lifetime::ONE_DAY)).unwrap().id;
        pretend(&w, Usage { requests: REQUEST_RECORD_CEILING, ..w.usage() });
        assert_eq!(block_on(relay.post_request(key(), Lifetime::ONE_DAY)), Err(CustodyError::StorageFull));
        envelopes_still_go_in(&relay, posted);
        assert_eq!(w.usage().requests, REQUEST_RECORD_CEILING - 1);
        assert!(block_on(relay.post_request(key(), Lifetime::ONE_DAY)).is_ok());
    }

    #[test]
    fn expired_requests_make_room_under_the_request_ceiling() {
        let w = World::default();
        let relay = w.relay();
        let old = block_on(relay.post_request(key(), Lifetime::MIN)).unwrap().id;
        pretend(&w, Usage { requests: REQUEST_RECORD_CEILING, ..w.usage() });
        w.advance(Lifetime::MIN.seconds());
        assert!(block_on(relay.post_request(key(), Lifetime::ONE_DAY)).is_ok());
        assert!(w.kv.get_record(&keys::request(&old)).is_none(), "the expired request was purged first");
        assert_eq!(w.usage().requests, REQUEST_RECORD_CEILING);
    }

    #[test]
    fn chunks_cannot_take_the_bytes_kept_for_envelopes() {
        let w = World::default();
        let relay = w.relay();
        let file = pending_file(&relay);
        let posted = block_on(relay.post_request(key(), Lifetime::ONE_DAY)).unwrap().id;
        let len = MIN_CHUNK_LEN as u64;
        // One byte short of room for the chunk below the reserve.
        pretend(&w, Usage { object_bytes: OBJECT_BYTES_CEILING - ENVELOPE_BYTES_RESERVE - len + 1, ..w.usage() });
        let before = w.kv.snapshot();
        let objects = w.bucket.len();
        assert_eq!(block_on(relay.put_chunk(&file, at(0), chunk(1, MIN_CHUNK_LEN))), Err(CustodyError::StorageFull));
        assert_eq!(w.kv.snapshot(), before);
        assert_eq!(w.bucket.len(), objects, "nothing reached the bucket");
        envelopes_still_go_in(&relay, posted);
        // Right up to the reserve, a chunk still goes in.
        pretend(&w, Usage { object_bytes: OBJECT_BYTES_CEILING - ENVELOPE_BYTES_RESERVE - len, ..w.usage() });
        assert!(block_on(relay.put_chunk(&file, at(0), chunk(1, MIN_CHUNK_LEN))).is_ok());
    }

    #[test]
    fn requests_and_chunks_leave_the_last_writes_of_the_day_to_deposits() {
        let w = World::default();
        let relay = w.relay();
        let file = pending_file(&relay);
        let posted = block_on(relay.post_request(key(), Lifetime::ONE_DAY)).unwrap().id;
        pretend(&w, Usage { storing_writes: STORING_WRITES_PER_DAY - DEPOSIT_WRITES_RESERVE, ..w.usage() });
        assert_eq!(block_on(relay.post_request(key(), Lifetime::ONE_DAY)), Err(CustodyError::StorageFull));
        assert_eq!(block_on(relay.put_chunk(&file, at(0), chunk(1, MIN_CHUNK_LEN))), Err(CustodyError::StorageFull));
        envelopes_still_go_in(&relay, posted);
    }

    #[test]
    fn requests_and_chunks_leave_the_last_records_to_deposits() {
        let w = World::default();
        let relay = w.relay();
        let file = pending_file(&relay);
        let posted = block_on(relay.post_request(key(), Lifetime::ONE_DAY)).unwrap().id;
        pretend(&w, Usage { records: RECORD_CEILING - DEPOSIT_RECORD_RESERVE, ..w.usage() });
        assert_eq!(block_on(relay.post_request(key(), Lifetime::ONE_DAY)), Err(CustodyError::StorageFull));
        assert_eq!(block_on(relay.put_chunk(&file, at(0), chunk(1, MIN_CHUNK_LEN))), Err(CustodyError::StorageFull));
        envelopes_still_go_in(&relay, posted);
    }

    /// The usage record as version 2 wrote it: no count of storing rows.
    fn second_version(usage: Usage) -> Vec<u8> {
        let mut bytes = first_version(usage);
        bytes[0] = 2;
        bytes.extend_from_slice(&usage.requests.to_be_bytes());
        bytes.extend_from_slice(&usage.request_writes.to_be_bytes());
        bytes
    }

    #[test]
    fn the_day_of_the_upgrade_counts_every_row_so_far_as_storing() {
        let w = World::default();
        let relay = w.relay();
        let id = block_on(relay.deposit(sealed(1), BURN, Lifetime::ONE_DAY, None)).unwrap().id;
        block_on(relay.open(&id)).unwrap();
        let held = w.usage();
        assert!(held.writes > held.storing_writes);
        w.kv.tamper(keys::USAGE, second_version(held));
        // The stricter reading: that day's limits are no looser than before.
        assert_eq!(w.usage(), Usage { storing_writes: held.writes, ..held });
        w.clock.advance(86_400 - w.clock.0.get().rem_euclid(86_400));
        block_on(relay.deposit(sealed(1), BURN, Lifetime::ONE_DAY, None)).unwrap();
        assert_eq!(w.usage().storing_writes, w.usage().writes);
        w.assert_empty();
    }

    /// The usage record as version 1 wrote it: no request counters.
    fn first_version(usage: Usage) -> Vec<u8> {
        let mut bytes = vec![1];
        bytes.extend_from_slice(&usage.object_bytes.to_be_bytes());
        bytes.extend_from_slice(&usage.records.to_be_bytes());
        bytes.extend_from_slice(&usage.day.to_be_bytes());
        bytes.extend_from_slice(&usage.writes.to_be_bytes());
        bytes
    }

    #[test]
    fn requests_from_before_the_upgrade_never_underflow_the_request_counter() {
        let w = World::default();
        let relay = w.relay();
        let expiring = block_on(relay.post_request(key(), Lifetime::MIN)).unwrap().id;
        let answered = block_on(relay.post_request(key(), Lifetime::ONE_DAY)).unwrap().id;
        let held = w.usage();
        w.kv.tamper(keys::USAGE, first_version(held));
        let upgraded = w.usage();
        assert_eq!((upgraded.requests, upgraded.request_writes), (0, 0));
        assert_eq!(upgraded, Usage { requests: 0, request_writes: 0, ..held });
        // Answering and purging requests the counter never saw leave it at zero.
        block_on(relay.answer_request(answered, answer())).unwrap();
        assert_eq!(w.usage().requests, 0);
        w.advance(Lifetime::MIN.seconds());
        assert_eq!(block_on(relay.purge_expired()).unwrap(), 1);
        assert!(w.kv.get_record(&keys::request(&expiring)).is_none());
        assert_eq!(w.usage().requests, 0);
        block_on(relay.post_request(key(), Lifetime::ONE_DAY)).unwrap();
        assert_eq!(w.usage().requests, 1);
        w.assert_empty();
    }
}

mod adversary {
    use super::*;

    #[test]
    fn two_opens_that_both_found_the_secret_burn_it_once() {
        let w = World::default();
        let vault = w.vault();
        let id = block_on(w.relay().deposit(sealed(1), BURN, Lifetime::ONE_HOUR, None)).unwrap().id;
        let ledger = vault.ledger();
        let now = w.clock.now();
        let first = ledger.find(now, &id).unwrap().unwrap();
        let second = ledger.find(now, &id).unwrap().unwrap();
        let claim = custody::ClaimDigest::from_array([1; 32]);
        assert!(ledger.commit_open(now, &id, &first.payload.object, &claim).unwrap().is_some());
        assert!(ledger.commit_open(now, &id, &second.payload.object, &claim).unwrap().is_none());
    }

    #[test]
    fn two_claims_of_one_file_leave_it_to_the_first() {
        let w = World::default();
        let vault = w.vault();
        let id = deposit_file(&w.relay(), BURN);
        let (ledger, now) = (vault.ledger(), w.clock.now());
        let found = ledger.find(now, &id).unwrap().unwrap();
        let (a, b) = (custody::ClaimDigest::from_array([1; 32]), custody::ClaimDigest::from_array([2; 32]));
        assert!(ledger.commit_open(now, &id, &found.payload.object, &a).unwrap().is_some());
        assert!(ledger.commit_open(now, &id, &found.payload.object, &b).unwrap().is_none());
        assert!(ledger.open_chunk(now, &id, at(0), Some(&b)).unwrap().is_none());
        assert!(!ledger.burn_chunk(now, &id, at(0), &b).unwrap());
        assert!(ledger.burn_chunk(now, &id, at(0), &a).unwrap());
        assert!(!ledger.burn_chunk(now, &id, at(0), &a).unwrap(), "each chunk burns once");
    }

    #[test]
    fn a_write_that_fails_halfway_leaves_no_half_step() {
        for nth in 1..12 {
            let w = World::default();
            let relay = w.relay();
            let id = deposit_file(&relay, BURN);
            let before = w.kv.snapshot();
            w.kv.fail_write.set(nth);
            let outcome = block_on(relay.open(&id));
            w.kv.fail_write.set(0);
            if outcome.is_err() {
                assert_eq!(w.kv.snapshot(), before, "failing write {nth}");
                assert!(block_on(relay.open(&id)).is_ok(), "still opens after failing write {nth}");
            }
        }
    }

    #[test]
    fn a_damaged_record_reads_as_a_fault_never_as_other_data() {
        let w = World::default();
        let relay = w.relay();
        let id = block_on(relay.deposit(sealed(1), KEEP, Lifetime::ONE_DAY, Some(&token(1)))).unwrap().id;
        let key = keys::deposit(&id);
        let good = w.kv.get_record(&key).unwrap();
        for damage in [vec![], good[..good.len() - 1].to_vec(), [good.clone(), vec![0]].concat(), {
            let mut flipped = good.clone();
            flipped[1] = 7;
            flipped
        }] {
            w.kv.tamper(&key, damage);
            assert_eq!(block_on(relay.open(&id)), Err(CustodyError::VaultUnavailable));
            assert_eq!(block_on(relay.revoke(&id, &token(1))), Err(CustodyError::VaultUnavailable));
        }
        w.kv.tamper(keys::USAGE, vec![1, 2, 3]);
        assert_eq!(
            block_on(relay.deposit(sealed(2), KEEP, Lifetime::ONE_DAY, None)),
            Err(CustodyError::VaultUnavailable)
        );
    }

    #[test]
    fn a_vault_that_cannot_be_reached_fails_closed() {
        let w = World::default();
        let relay = w.relay();
        let id = block_on(relay.deposit(sealed(1), BURN, Lifetime::ONE_HOUR, None)).unwrap().id;
        w.kv.down.set(true);
        assert_eq!(block_on(relay.open(&id)), Err(CustodyError::VaultUnavailable));
        w.kv.down.set(false);
        assert_eq!(block_on(relay.open(&id)).unwrap().payload, sealed(1));
    }

    #[test]
    fn a_garbled_reply_is_a_fault_and_never_a_payload() {
        let w = World::default();
        let link = Loopback::new(w.vault());
        let remote = RemoteVault::new(&link);
        let deposit = custody::Deposit {
            id: DropId::from_slice(&[1; 16]).unwrap(),
            payload: sealed(1),
            retention: BURN,
            lifetime: Lifetime::ONE_HOUR,
            revocation: None,
            chunks: None,
        };
        for garble in
            [vec![], vec![0xFF], crate::core::Reply::Flag(true).encode(), crate::core::Reply::Opened(None).encode()]
        {
            *link.garble.borrow_mut() = Some(garble);
            assert_eq!(block_on(remote.deposit(&deposit)), Err(CustodyError::VaultUnavailable));
        }
        *link.garble.borrow_mut() = Some(crate::core::Reply::Failed(CustodyError::StorageFull).encode());
        assert_eq!(block_on(remote.deposit(&deposit)), Err(CustodyError::StorageFull));
    }

    #[test]
    fn a_call_that_does_not_decode_is_refused() {
        let w = World::default();
        let vault = w.vault();
        for junk in [vec![], vec![0], vec![2, 1, 2, 3], vec![13, 0]] {
            assert_eq!(
                block_on(super::super::serve(&vault, &junk)),
                crate::core::Reply::Failed(CustodyError::VaultUnavailable).encode()
            );
        }
        assert_eq!(w.kv.keys(), Vec::<String>::new());
    }

    #[test]
    fn stale_expiry_entries_are_swept_without_touching_live_records() {
        let w = World::default();
        let relay = w.relay();
        let id = block_on(relay.deposit(sealed(1), KEEP, Lifetime::ONE_DAY, None)).unwrap().id;
        // An index entry pointing at a time the record no longer has.
        let stale = keys::expiry(UnixTime(w.clock.0.get() - 10), keys::Kind::Deposit, &id);
        w.kv.tamper(&stale, vec![]);
        assert_eq!(block_on(relay.purge_expired()).unwrap(), 0);
        assert!(w.kv.get_record(&stale).is_none());
        assert!(block_on(relay.open(&id)).is_ok());
    }

    #[test]
    fn one_unreadable_record_never_stops_the_others_from_expiring() {
        let w = World::default();
        let relay = w.relay();
        let bad = block_on(relay.deposit(sealed(1), KEEP, Lifetime::MIN, None)).unwrap().id;
        let bad_request = block_on(relay.post_request(key(), Lifetime::MIN)).unwrap().id;
        w.advance(1);
        for tag in 2..6 {
            block_on(relay.deposit(sealed(tag), KEEP, Lifetime::MIN, None)).unwrap();
        }
        // As a later version of the relay would write it, read after a rollback.
        for key in [keys::deposit(&bad), keys::request(&bad_request)] {
            let mut newer = w.kv.get_record(&key).unwrap();
            newer[0] = 0x7F;
            w.kv.tamper(&key, newer);
        }
        w.kv.tamper("x000", vec![]);
        w.advance(Lifetime::MIN.seconds());
        // The run does all its work, then fails: the damage must be seen.
        assert_eq!(block_on(relay.purge_expired()), Err(CustodyError::VaultUnavailable));
        let left: Vec<String> = w.kv.keys().into_iter().filter(|k| k.starts_with(['d', 'r', 'x'])).collect();
        assert_eq!(left, [keys::deposit(&bad), keys::request(&bad_request)], "only the unreadable ones stay");
        assert_eq!(w.kv.keys().iter().filter(|k| k.starts_with('z')).count(), 3, "out of the way, not forgotten");
        // Told once; what was set aside stays counted, with its bytes.
        assert_eq!(block_on(relay.purge_expired()), Ok(0));
        w.advance(GARBAGE_GRACE_SECONDS);
        assert_eq!(block_on(relay.collect_garbage(|| true)), Ok(4));
        assert_eq!(w.bucket.len(), 1);
        assert_eq!((w.usage().records, w.usage().requests), (2, 1));
        assert!(w.usage().object_bytes > 0);
    }

    #[test]
    fn one_unreadable_garbage_entry_never_stops_the_others_from_going() {
        let w = World::default();
        let relay = w.relay();
        for tag in 1..5 {
            block_on(relay.deposit(sealed(tag), KEEP, Lifetime::MIN, None)).unwrap();
        }
        w.advance(Lifetime::MIN.seconds());
        assert_eq!(block_on(relay.purge_expired()), Ok(4));
        let entry = w.kv.keys().into_iter().find(|k| k.starts_with('o')).unwrap();
        w.kv.tamper(&entry, vec![0x7F]);
        w.kv.tamper("g000", vec![]);
        w.advance(GARBAGE_GRACE_SECONDS);
        // Each kind of damage fails one run, and the next goes on.
        for _ in 0..2 {
            assert_eq!(block_on(relay.collect_garbage(|| true)), Err(CustodyError::VaultUnavailable));
        }
        assert_eq!(w.bucket.len(), 0, "even the unreadable entry's object went");
        assert!(w.kv.keys().iter().all(|k| !k.starts_with('g')), "{:?}", w.kv.keys());
        assert_eq!(w.kv.keys().iter().filter(|k| k.starts_with('z')).count(), 2);
        assert_eq!(block_on(relay.collect_garbage(|| true)), Ok(0));
        assert_eq!(w.usage().records, 1);
    }

    #[test]
    fn a_store_that_fails_sets_nothing_aside() {
        let w = World::default();
        let relay = w.relay();
        block_on(relay.deposit(sealed(1), KEEP, Lifetime::MIN, None)).unwrap();
        w.advance(Lifetime::MIN.seconds());
        w.kv.down.set(true);
        assert_eq!(block_on(relay.purge_expired()), Err(CustodyError::VaultUnavailable));
        w.kv.down.set(false);
        assert_eq!(block_on(relay.purge_expired()), Ok(1));
    }

    #[test]
    fn the_object_store_never_learns_which_deposit_an_object_belongs_to() {
        let w = World::default();
        let relay = w.relay();
        let id = deposit_file(&relay, KEEP);
        // Names are drawn fresh for each object, never made from the id.
        let names = w.bucket.names();
        assert_eq!(names.len(), 4);
        assert!(names.iter().all(|n| n.as_bytes() != id.as_bytes()));
    }

    #[test]
    fn a_purge_that_finds_a_flood_takes_it_in_batches() {
        let w = World::default();
        let relay = w.relay();
        for _ in 0..(PURGE_BATCH + 7) {
            block_on(relay.post_request(key(), Lifetime::MIN)).unwrap();
        }
        w.advance(Lifetime::MIN.seconds());
        let swept = w.vault().ledger().purge_batch(w.clock.now()).unwrap();
        assert_eq!((swept.gone, swept.more), (PURGE_BATCH as u64, true));
        assert_eq!(block_on(relay.purge_expired()).unwrap(), 7);
        w.assert_empty();
    }

    #[test]
    fn one_relay_call_is_one_durable_object_request() {
        let w = World::default();
        let link = Loopback::new(w.vault());
        let relay = Custodian::new(RemoteVault::new(&link), &w.bucket, ToyDigest, &w.ids);
        let id = block_on(relay.deposit(sealed(1), BURN, Lifetime::ONE_HOUR, None)).unwrap().id;
        block_on(relay.open(&id)).unwrap();
        assert_eq!(link.calls.get(), 2);
    }
}

#[test]
fn unused_request_type_is_the_custody_one() {
    // Keeps the import honest: requests travel as Custody's own type.
    let _: Option<Request> = None;
}
