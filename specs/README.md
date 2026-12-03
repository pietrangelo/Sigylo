# Formal models (Quint)

Models of the places where Sigylo's guarantees depend on how asynchronous
steps interleave, written in [Quint](https://quint-lang.org) and checked by
random simulation, by bounded model checking (Apalache), by mutation tests,
and by replaying their traces against the real Rust code.

| Module | Boundary | Status |
|---|---|---|
| `custody_r2_gc.qnt` | vault Durable Object, R2 `sigylo-chunks`, garbage cron | done |
| `pq_request_handshake.qnt` | request mode: key on the relay, envelope upload, revocation | planned |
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
./gen_traces.sh                   # rewrites traces/*.itf.json
cargo test -p vault --test mbt_custody_r2_gc --test spec_constants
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

`crates/vault/tests/mbt_custody_r2_gc.rs` replays every trace in `traces/`
against the real stack (`Custodian` -> `RemoteVault` -> wire -> `LedgerVault`
-> `Ledger`) over an in-memory Durable Object storage and a scripted R2
whose calls wait until the trace says they take effect, with the outcome it
chose. After each step the deposit record, both garbage indexes, the bucket
and the PUTs in flight must equal the model's. `MBT_TRACE=<file>` replays
one trace.

The traces are the witnesses above plus four random walks of `stepChaos`
(14 traces, 793 steps). Bugs injected into the Rust code are caught by the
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
