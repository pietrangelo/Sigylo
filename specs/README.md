# Formal models (Quint)

Models of the places where Sigylo's guarantees depend on how asynchronous
steps interleave, written in [Quint](https://quint-lang.org) and checked by
random simulation, by bounded model checking (Apalache), by mutation tests,
and by replaying their traces against the real Rust code.

| Module | Boundary | Status |
|---|---|---|
| `custody_r2_gc.qnt` | vault Durable Object, R2 `sigylo-chunks`, garbage cron | done |
| `pq_request_handshake.qnt` | request mode: key on the relay, the answer's hand-off into the inbox, the sender's client | done |
| `accounts_volatile_do.qnt` | `SigyloAccounts`: KV state against in-memory OPAQUE logins and counters | planned |

Cryptography is out of scope: keys, digests, tokens and payloads are plain
identifiers. The models check who may see what, when, and that nothing is
lost or left behind.

## Running

```sh
cd specs
npm ci --ignore-scripts          # Quint 0.35.0, pinned by package-lock.json
./check.sh                        # types, simulation, scenarios, B2, mutants
./check.sh --verify               # and Apalache (needs a JVM; downloads Apalache once)
./gen_traces.sh                   # rewrites traces/<model>/*.itf.json
cargo test -p vault --test mbt_custody_r2_gc --test mbt_pq_request_handshake --test spec_constants
```

`QUINT_BACKEND=rust` makes simulation much faster where Quint can download
its Rust evaluator. `SAMPLES`, `STEPS` and `SEED` tune `check.sh`.

## `custody_r2_gc.qnt`

One file deposit of `CHUNKS` chunks (0 is a plain secret) lives its whole
life while two readers, the sender and the cron race, R2 calls fail or stay
in flight, and the Durable Object or the Worker restarts. Each action is one
step of the Rust code, so every interleaving the real `await`s allow is
explored:

| Action | Rust |
|---|---|
| `reservePayload`, `commitDeposit` | `LedgerVault::store_then`: `Ledger::reserve_payload`, R2 put, `Ledger::deposit` |
| `reserveChunk`, `recordChunk` | `Custodian::put_chunk`: `Ledger::reserve_chunk`, R2 put, `Ledger::put_chunk` |
| `land(o, ok / lost / writtenErr)` | an R2 PUT taking effect, also after its caller died |
| `find`, `getPayload`, `commitOpen` | `LedgerVault::open`: `Ledger::find`, R2 get, `Ledger::commit_open` |
| `openChunk`, `getChunk`, `release` | `Custodian::release_chunk`: `Ledger::open_chunk`, R2 get, `Ledger::burn_chunk` |
| `revoke` | `Ledger::revoke`, then `Custodian::discard` |
| `discardDelete`, `discardForget` | `Custodian::discard`, `LedgerVault::settle`: R2 delete, then `Ledger::forget_garbage` |
| `purge`, `listGarbage`, `gcDelete`, `gcForget` | the cron's `chores`: `purge_expired`, then one batch of `collect_garbage` |
| `tick`, `evict`, `lifecycleExpire` | time, a restart (`evictMemory`), the bucket's 8-day rule |

There is no `Uploading / Ready / Reading` enum in the code: the state of a
deposit is read off its record. *Uploading* is a file with a missing chunk
(`completes_at` set), *Ready* a complete unclaimed record, *Reading* a
claimed burn-after-reading file (the claim is the exclusive lock, and exists
only for those), and *Burned / Revoked / Expired* a missing record, which the
model tells apart only in a ghost variable (`fate`).

Time is in minutes and the constants are the real ones;
`crates/vault/tests/spec_constants.rs` fails if Rust, `wrangler.toml` or the
deploy workflow drift from the model.

### Properties

| | Property | What it rules out |
|---|---|---|
| S1 | `liveObjectsDurable` | a live deposit missing a chunk or its manifest in R2, or having it in the garbage |
| S2 | `noDeleteOfLiveObject` | any R2 delete (cron or discard) naming a live object |
| S3 | `everyObjectTracked` | an object in R2, or on its way, that neither the record nor the garbage knows: an orphan the cron can never find |
| S4 | `readOnce` | a burn-after-reading deposit opened twice, a chunk handed out twice or to anyone but the reader holding the claim |
| S5 | `noHandOutAfterGone` | a chunk handed out without a live record authorizing it at its linearization point (after a burn, a revocation or an expiry) |
| S6 | `noOverwrite` | a recorded chunk replaced, a file opened before it is complete, a hand-out carrying another object |
| S7 | `lifecycleNeverHitsLive` | the 8-day lifecycle rule deleting something still live |
| L1 | `gcConverges` | garbage left behind: once the deposit is over and nothing fails, the third cron run finds R2 and the garbage empty, whatever restarts and half-failed deletes did before |

L1 is liveness written as bounded safety (the number of cron runs is
counted), which Apalache and the simulator both check; a pure temporal
property would need fairness the tools handle poorly.

The `W_*` values are witnesses: `check.sh` requires each to be violated, i.e.
the scenario it names (a file burned chunk by chunk, a claim that expires, a
revocation while a chunk is being read, two readers racing, a partial
delete, a cron run during an upload, a chunk refused as stale, convergence)
is actually reached, so no
property holds only because its scenario never happens.

### Simulation profiles

A uniform random walk over `step` rarely gets a file through: a single
5-minute clock jump between two steps of an upload makes its reservation
stale. The `step*` profiles are restrictions of `step` (fewer outcomes,
smaller clock jumps), so every trace they produce is a trace of the full
model: `stepCalm` (nothing fails), `stepRevoke`, `stepHours` (hour jumps),
`stepFaulty` (R2 fails), `stepChaos` (R2 fails, restarts, revocations).
Apalache explores `step` itself, exhaustively up to its bound: every
property holds on `custody_r2_gc_small` up to 8 steps (about 3 minutes) and
on `custody_r2_gc_secret` up to 10 (about 2 minutes). `openChunk` is guarded
by `CHUNKS > 0` in `step` because Apalache 0.62.4 reports a spurious deadlock
when a plain secret leaves it no chunk index to pick.

### Known limit B2

An R2 PUT still in flight when its 15-minute reservation falls due is
listed and forgotten by the cron before it lands, and the object then sits
in R2 out of the garbage's sight until the 8-day lifecycle rule removes it
(audit 2026-11-04, B2). The instance `custody_r2_gc_b2` allows such a PUT,
and `check.sh` requires S3 to fail there. The real instances bound a PUT to
14 minutes.

### Mutants

`custody_r2_gc_mutants.qnt` injects one bug per module that the Rust code
guards against; `check.sh` requires each to be caught:

| Mutant | Bug | Caught by |
|---|---|---|
| m1 | `put_chunk` without the freshness check | S1 |
| m2 | the cron forgets a batch whose delete failed | S3 |
| m3 | the PUT goes out before the name is reserved | S3 |
| m4 | `commit_open` trusts what `find` saw | S4 |
| m5 | a burn file's chunk handed out without `burn_chunk` counting | S5 |
| m6 | `purge` drops records without their objects joining the garbage | L1 |
| m7 | `put_chunk` records a retry over a chunk already in | S6 |

### Model-based tests

`crates/vault/tests/mbt_custody_r2_gc.rs` replays every trace in `traces/custody_r2_gc/`
against the real stack (`Custodian` -> `RemoteVault` -> wire -> `LedgerVault`
-> `Ledger`) over an in-memory Durable Object storage and a scripted R2
whose calls wait until the trace says they take effect, with the outcome it
chose. After each step the deposit record, both garbage indexes, the bucket
and the PUTs in flight must equal the model's. `MBT_TRACE=<absolute path>`
replays one trace. The in-memory ports and the ITF reader are shared with
the other replays, in `crates/vault/tests/mbt/`.

The traces are the witnesses above plus four random walks of `stepChaos`
(14 traces, 792 steps). Bugs injected into the Rust code are caught by the
replay, for instance `Custodian::release_chunk` handing a chunk out without
`burn_chunk` (the slot stays filled: `burned_file`), or `Ledger::put_chunk`
without its freshness check (the stale chunk is recorded instead of
discarded: `stale_chunk_refused`).

### Modelling choices

- One deposit, two readers, one sender with one retry per chunk, at most two
  R2 faults and one restart per run; `custody_r2_gc_small` and
  `custody_r2_gc_tiny` are smaller still for Apalache.
- Ceilings, daily write budgets and the request flow are left out (the
  request flow is `pq_request_handshake.qnt`).
- A restart drops every call in flight and every deletion queued after a
  reply; a PUT already sent may still land. A DELETE cut short is modelled
  as never sent (sending it later deletes only garbage, whose names are
  never reused).
- Readers retry after a failed read; a burned plain secret ends its reader.

## `pq_request_handshake.qnt`

A recipient posts a request (its public key under a public id, and a
private inbox); a sender fetches the key, seals an answer and posts it; the
relay consumes the request and files the answer in the inbox in one atomic
ledger step; a file answer's chunks follow into the inbox; the recipient
opens it. Two answerers race: `s1`, the sender the recipient asked, whose
browser runs the real client logic, and `s2`, a stranger who saw the
request link. Replies get lost on the client's network or between the
Worker and the Durable Object, R2 calls fail or stay in flight, the Durable
Object restarts, the request and the answer expire.

There is no `Revoked` state: in the code a request cannot be withdrawn and
an answer is filed without a revocation token. Time is in seconds (the
client keeps a 30-second margin); `spec_constants.rs` checks the constants
here too, and the margin in `web/src/lib/files.ts`.

| Action | Code |
|---|---|
| `post` | `Custodian::post_request`, `Ledger::post_request` |
| `fetch(a)` | `Custodian::fetch_request`, then the client's fingerprint and expected-sender checks (`Answer.svelte`); the stranger skips them |
| `startAnswer(a)` | `LedgerVault::answer_request`: the `fetch_request` precheck, then `store_then`: `Ledger::reserve_payload` and the envelope's PUT |
| `land(o, ok / lost / writtenErr)` | an R2 PUT taking effect, also after its caller died |
| `fileAnswer(a)` | `Ledger::answer_request`: consumes the live request and files the answer, or refuses (store_then then discards) |
| `discardDelete`, `discardForget` | the discard before the reply: R2 delete, then `Ledger::forget_garbage` |
| `resume(a)`, `pushChunk(a)`, `recordChunk(a)` | `files.ts` `resumeUpload` starting, `Custodian::put_chunk` (`Ledger::reserve_chunk`, PUT, `Ledger::put_chunk`) |
| `receive(a, delivered / network / vaultLost)` | the client reading the reply (`Answer.svelte` `send`, `resumeUpload`) |
| `open` | `Custodian::open` on the inbox, then the recipient's expected-sender check |
| `purge`, `listGarbage`, `gcDelete`, `gcForget` | the cron |
| `tick`, `evict` | time, a restart of the Durable Object |

### Properties

| | Property | What it rules out |
|---|---|---|
| R1 | `answeredOnce` | a request answered twice, an answer filed over another |
| R2 | `atomicHandOff` | a request consumed without its answer filed (or the reverse), a request that vanishes unanswered before it expires |
| R3 | `inboxStaysPrivate` | the inbox known to anyone but the recipient and the one whose answer was filed |
| R4 | `noLateAnswer` | an answer filed after the request expired |
| R5 | `noOrphanCiphertext` | a live answer's object missing or deleted; an envelope or chunk in R2 that neither the record nor the garbage knows |
| R6 | `clientBeliefSound` | the sender's client counting a chunk as stored that is not, saying "answered" when it is not, or saying "expired or already answered" about its own answer |
| R7 | `rightKeyRightSender` | the honest sender sealing to a key the relay substituted; the recipient accepting an answer from someone other than the sender it named |
| L1 | `converges` | anything left behind: three clean cron runs after the story ends find no request, no answer, nothing in R2 or the garbage |

Witnesses (`W_*`, each must be reached): a file answered, the recipient
reading, a race lost, an answer refused after its envelope went up, one
refused because the request expired meanwhile, "may have arrived" after a
lost reply, a file abandoned halfway and cleaned up, a 404 on an unsure
chunk trusted as "already in", a substituted key refused, convergence.

Profiles: `stepCalm`, `stepMinutes` (minutes jump, uploads and requests
expire), `stepLossy` (replies get lost), `stepSlow` (PUTs fail, replies
arrive late), `stepChaos`. Apalache explores `step` itself: every property
holds on `pq_request_handshake_small` up to 8 steps (about 2 minutes).

### Findings (2026-12-04), fixed in the web client

- **F1**: `resumeUpload` took `now` once per loop and judged every 404 by
  it. A loop started inside the incomplete-file window could get the 404 of
  an unsure chunk after the file expired, count it as "already in" and tell
  the sender the answer (or a deposit) went through. Now the clock is read
  when each 404 comes back (`m7_staleLoopClock`).
- **F2**: a reply lost between the Worker and the Durable Object reaches the
  client as `VaultUnavailable`, which `mayHaveArrived` ignored: after its
  own answer was filed, a retry told the sender "expired or already
  answered" instead of "may have arrived". Now `VaultUnavailable` counts
  (`m8_vaultLostNotMaybe`).

### Known limits

`check.sh` requires each to break its property:

- **Squatting** (`K_squatting`): whoever holds the request link can answer
  first and use the request up. With an expected sender the recipient
  rejects that answer when opening it, but has to post a new request.
- **Slow receipt** (`pq_request_handshake_slowreceipt`, R6): the 30-second
  margin assumes the answer's receipt reaches the sender within 30 seconds
  of the relay filing it; later, a 404 just past the file's expiry can be
  trusted as "already in".
- **Slow PUT** (`pq_request_handshake_slowput`, R6): a chunk whose PUT and
  record take longer than RESERVATION_FRESH (5 minutes) is refused as stale
  and the relay answers NotFound, which the client cannot tell from "already
  in" when an earlier send of that chunk may have arrived. The real
  instances bound it below 5 minutes.

### Mutants

`pq_request_handshake_mutants.qnt`:

| Mutant | Bug | Caught by |
|---|---|---|
| m1 | `Ledger::answer_request` without the expiry check | R4 |
| m2 | the request consumed in one step, the answer filed in another | R2 |
| m3 | filing leaves the envelope's reservation in the garbage | R5 |
| m4 | `fetch_request` also reveals the inbox | R3 |
| m5 | answering does not consume the request | R1 |
| m6 | the client counts every 404 on a chunk as "already in" | R6 |
| m7 | F1: the client judges a 404 by the loop's start | R6 |
| m8 | F2: `VaultUnavailable` not read as "may have arrived" | R6 |

### Model-based tests

`crates/vault/tests/mbt_pq_request_handshake.rs` replays the traces in
`traces/pq_request_handshake/` (the witnesses above, the squatting limit
and four random walks of `stepChaos`: 14 traces, 702 steps) against the
real stack. The relay's
side of every action runs on the real code, and what it answered each call
must be what the model says; the clients' decisions are the model's. After
each step the request record, the answer in the inbox, both garbage
indexes, the bucket and the PUTs in flight must equal the model's. Bugs
injected into the Rust code are caught by the replay: `Ledger::answer_request`
ignoring the request's expiry (`late_refused`) or leaving the request in
place, `store_then` keeping a refused envelope.

The client's half of F1 and F2 is covered by `web/tests/files.test.ts` and
`web/tests/messages.test.ts`, which fail on the old code.

### Modelling choices

- One request, two answerers with one retry each, one file of two chunks
  (or a plain secret) with one retry per chunk.
- The recipient's open runs to its end in one step (its races are those of
  `custody_r2_gc.qnt`), and deletions after a reply are left to the cron.
- Keys, fingerprints and signatures are names; a hostile relay may serve a
  substituted key from the start.
- A lost reply is lost after the relay acted; a restart turns every call
  still at work into `VaultUnavailable` for its client.
