// -*- mode: Bluespec; -*-
//
// Accounts: registration and OPAQUE login, sessions, the keyring, signing
// out everywhere and closing the account, over the accounts Durable Object
// (`SigyloAccounts`). Its storage keeps the account record, the keyring and
// the sessions; its memory (`Scratch`) keeps the logins between KE2 and KE3
// and the attempt counters, and loses them when the object restarts.
//
// The relay's use cases (`access::Gatekeeper`) run in the Worker, and each
// of them makes several requests to the object, one after the other: a
// login reads the record, counts the attempt, parks the login, and later
// takes it, reads the record again and opens the session. Other requests
// run in between. Every action here is one such request (one atomic step of
// `AccountLedger` or `Scratch`), or one decision of a client.
//
// One name, so one account id, which changes hands: alice registers it on
// two devices (d1, d2), and once she closes it bob (b) or mallory (m) may
// register it again. Mallory guesses passwords and may steal a session
// token. Cryptography is out of scope: a KE3 is sent only by a device whose
// person registered the record the KE2 was made with (OPAQUE's client fails
// otherwise), the server's login state opens only with that record (the
// record is in its AAD), passes are names bound to a record and an expiry.
//
// Time is in seconds; the constants are the real ones, checked by
// crates/vault/tests/spec_constants.rs. Pool sizes, the per-minute limit,
// the hourly cap and MAX_SESSIONS are parameters, so that small instances
// can reach them; the instances replayed on the real code use the real ones.
module accounts_volatile_do {
  // ---------------------------------------------------------------------
  // Parameters
  // ---------------------------------------------------------------------

  /// Attempts a minute per budget: VaultThrottle's limit (the Worker passes
  /// api::LOGIN_ATTEMPTS_PER_MINUTE, 10).
  const LIMIT: int
  /// Attempts an hour on the shared login budget (LOGIN_ATTEMPTS_PER_HOUR, 60).
  const HOURLY: int
  /// Sessions an account may hold (access::MAX_SESSIONS, 16).
  const MAX_SESSIONS: int
  /// The memory's pools, in units of COUNTER_COST (128 bytes): SHARED_POOL,
  /// REGISTRATION_RESERVE, DEVICE_RESERVE.
  const SHARED: int
  const REG_RESERVE: int
  const DEV_RESERVE: int
  /// Registrations and logins each client may start in one run.
  const MAX_TRIES: int
  /// Keyring changes in one run.
  const MAX_WRITES: int
  /// Restarts of the object in one run.
  const MAX_EVICTIONS: int
  /// Whether the Worker may serve an old keyring (a hostile relay).
  const HOSTILE: bool
  /// "none" for the real system, or the name of an injected bug (see
  /// specs/accounts_volatile_do_mutants.qnt).
  const MUTANT: str

  // ---------------------------------------------------------------------
  // The real constants, in seconds and units
  // ---------------------------------------------------------------------

  /// vault::core::ATTEMPT_WINDOW_SECONDS
  pure val WINDOW = 60
  /// vault::core::ATTEMPT_HOUR_SECONDS
  pure val HOUR = 3600
  /// access::LOGIN_WINDOW_SECONDS
  pure val LOGIN_WINDOW = 60
  /// access::SESSION_SECONDS
  pure val SESSION = 43200
  /// access::PASS_SECONDS
  pure val PASS = 7776000
  /// COUNTER_COST and PARKED_LOGIN_COST, in units of COUNTER_COST.
  pure val COUNTER = 1
  pure val LOGIN = 3
  /// web/src/lib/account.ts update(): attempts on Conflict.
  pure val TRIES = 4
  /// Clock jumps: around every boundary above.
  pure val JUMPS = Set(1, 10, 29, 30, 59, 60, 61, 3599, 3600, 43199, 43200, 7776000)

  pure val CLIENTS = Set("d1", "d2", "b", "m")
  /// alice's devices, whose tokens mallory may steal.
  pure val VICTIMS = Set("d1", "d2")
  pure def person(c: str): str =
    if (c == "d1" or c == "d2") "alice" else if (c == "b") "bob" else "mallory"

  /// Counter keys: the shared login budget (its bucket is the account), the
  /// registration budget, and a device's budget, keyed by its pass (> 0).
  pure val LOGIN_KEY = -1
  pure val REG_KEY = -2

  // ---------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------

  /// The keyring as stored: version 0 is none. `changes` and `gen` are what
  /// the device sealed (the relay sees bytes); `rec` (ghost) is the record
  /// the account had when it was written.
  type Keyring = { version: int, changes: Set[int], gen: int, rec: int }
  /// A session record. `by` (ghost) is the client that opened it, `rec`
  /// (ghost) the record it was opened on, `handle` (ghost) its login.
  type Session = { expiresAt: int, by: str, rec: int, handle: int }
  /// A login between KE2 and KE3: the record its state was sealed with,
  /// the pool it is charged to, the device bucket it holds (0 none).
  type Login = { rec: int, expiresAt: int, pool: str, bucket: int }
  type Counter = { start: int, attempts: int, pool: str }
  /// The hourly tally of the shared login budget (attempts 0: none).
  type Hour = { start: int, attempts: int }
  /// The object's memory. `share` is the bucket holding the account's share
  /// of the device reserve and how many charges it has there (0: none).
  type Mem = {
    logins: int -> Login,
    counters: int -> Counter,
    hour: Hour,
    used: str -> int,
    share: { bucket: int, count: int },
  }
  /// A device pass: the record and expiry its tag binds (id 0: none).
  type Pass = { id: int, rec: int, expiresAt: int }
  /// A Gatekeeper call in the Worker, at the request it makes next.
  /// kind: none | register | login | finish; stage: admit | park | record | open.
  type Call = {
    kind: str, stage: str, rec: int, now: int, budget: str, bucket: int, handle: int, at: int,
  }
  /// A client. pc: idle | registering (holds the OPRF answer) | ke2 (holds
  /// KE2 and its handle) | finishing | reading | storing (the keyring loop).
  type Client = {
    pc: str, shown: str, tries: int, handle: int, token: int, pass: Pass,
    change: int, kver: int, kchanges: Set[int], kgen: int, ktries: int, watermark: int,
  }

  /// The object's storage: the account (its record, 0 when the name is
  /// free), the keyring, the sessions by token.
  var rec: int
  var keyring: Keyring
  var sessions: int -> Session
  /// The object's memory.
  var mem: Mem
  var calls: str -> Call
  var cli: str -> Client
  /// Ids drawn so far: records, tokens, login handles, passes, keyring changes.
  var nextRec: int
  var nextSid: int
  var nextHandle: int
  var nextPass: int
  var nextChange: int
  var now: int
  var evictions: int
  var lastPurge: int

  // Ghost state, only for the properties.
  var owners: int -> str                   // record -> who registered it
  var khist: Set[Keyring]                  // every keyring stored
  var admits: List[{ key: int, at: int }]  // attempts admitted
  var openedBy: Set[int]                   // handles that opened a session
  var revoked: Set[int]                    // tokens ended by a sign-out everywhere
  var revokedAt: int                       // the last handle drawn before it, -1 none
  var closedHandles: Set[int]              // logins parked when the account closed
  var lostHandles: Set[int]                // logins forgotten by a restart
  var saved: Set[(int, int)]               // (record, change) a device saw stored
  var errors: Set[str]
  var notes: Set[str]

  // ---------------------------------------------------------------------
  // The memory (vault/src/application/scratch.rs), as pure functions
  // ---------------------------------------------------------------------

  pure val NO_HOUR: Hour = { start: 0, attempts: 0 }
  pure val NO_SHARE = { bucket: 0, count: 0 }
  pure val EMPTY_MEM: Mem = {
    logins: Map(), counters: Map(), hour: NO_HOUR,
    used: Map("shared" -> 0, "reg" -> 0, "dev" -> 0), share: NO_SHARE,
  }

  pure def without(m: int -> a, k: int): int -> a = m.keys().exclude(Set(k)).mapBy(x => m.get(x))

  pure def poolSize(pool: str): int =
    if (pool == "shared") SHARED else if (pool == "reg") REG_RESERVE else DEV_RESERVE
  pure def free(m: Mem, pool: str): int = poolSize(pool) - m.used.get(pool)

  /// When a counter's window ends.
  pure def counterEnds(c: Counter): int = c.start + (if (MUTANT == "shortWindow") 1 else WINDOW)

  /// Gives units back to a pool, and a device charge back to the share.
  pure def refund(m: Mem, pool: str, units: int, bucket: int): Mem =
    val share =
      if (pool == "dev" and bucket > 0 and m.share.bucket == bucket)
        (if (m.share.count <= 1) NO_SHARE else { ...m.share, count: m.share.count - 1 })
      else m.share
    { ...m, used: m.used.set(pool, m.used.get(pool) - units), share: share }

  pure def removeLogin(m: Mem, h: int): Mem =
    if (not(m.logins.keys().contains(h))) m
    else
      val l = m.logins.get(h)
      refund({ ...m, logins: without(m.logins, h) }, l.pool, LOGIN, l.bucket)

  pure def removeCounter(m: Mem, k: int): Mem =
    val c = m.counters.get(k)
    refund({ ...m, counters: without(m.counters, k) }, c.pool, COUNTER, if (k > 0) k else 0)

  /// Removes everything expired at t.
  pure def sweep(m: Mem, t: int): Mem =
    val m1 = m.logins.keys().filter(h => m.logins.get(h).expiresAt <= t)
      .fold(m, (acc, h) => removeLogin(acc, h))
    val m2 = m1.counters.keys().filter(k => counterEnds(m1.counters.get(k)) <= t)
      .fold(m1, (acc, k) => removeCounter(acc, k))
    if (m2.hour.attempts > 0 and m2.hour.start + HOUR <= t) { ...m2, hour: NO_HOUR } else m2

  /// The pools a budget is charged to, in order.
  pure def chain(m: Mem, budget: str, bucket: int): List[str] =
    if (budget == "login") (if (MUTANT == "loginInDeviceReserve") ["dev", "shared"] else ["shared"])
    else if (budget == "registration") ["reg", "shared"]
    else if (m.share.bucket == 0 or m.share.bucket == bucket) ["dev", "shared"]
    else ["shared"]

  /// The first pool of the chain with `units` free, "" if none.
  pure def room(m: Mem, ch: List[str], units: int): str =
    ch.foldl("", (found, p) => if (found != "") found else if (free(m, p) >= units) p else "")

  pure def charge(m: Mem, budget: str, bucket: int, units: int): (Mem, str) =
    val p = room(m, chain(m, budget, bucket), units)
    if (p == "") (m, "")
    else
      val share = if (p == "dev" and budget == "device") { bucket: bucket, count: m.share.count + 1 } else m.share
      ({ ...m, used: m.used.set(p, m.used.get(p) + units), share: share }, p)

  pure def countHour(m: Mem, t: int): Mem =
    if (m.hour.attempts > 0 and m.hour.start + HOUR > t) { ...m, hour: { ...m.hour, attempts: m.hour.attempts + 1 } }
    else { ...m, hour: { start: t, attempts: 1 } }

  pure def keyOf(budget: str, bucket: int): int =
    if (budget == "login") LOGIN_KEY else if (budget == "registration") REG_KEY else bucket

  /// Scratch::admit: the memory after, whether admitted, and why not
  /// (room | hour | limit).
  pure def admitMem(m0: Mem, budget: str, bucket: int, t: int): (Mem, bool, str) =
    val m = sweep(m0, t)
    val key = keyOf(budget, bucket)
    val need = if (budget == "registration") COUNTER else COUNTER + LOGIN
    if (room(m, chain(m, budget, bucket), need) == "") (m, false, "room")
    else if (budget == "login" and MUTANT != "noHourly" and m.hour.attempts >= HOURLY and m.hour.start + HOUR > t)
      (m, false, "hour")
    else if (m.counters.keys().contains(key))
      val c = m.counters.get(key)
      val m1 = { ...m, counters: m.counters.set(key, { ...c, attempts: c.attempts + 1 }) }
      if (c.attempts + 1 <= LIMIT) (if (budget == "login") countHour(m1, t) else m1, true, "")
      else (m1, false, "limit")
    else
      val ch = charge(m, budget, bucket, COUNTER)
      if (ch._2 == "") (m, false, "room")
      else
        val m1 = { ...ch._1, counters: ch._1.counters.put(key, { start: t, attempts: 1, pool: ch._2 }) }
        (if (budget == "login") countHour(m1, t) else m1, true, "")

  /// Scratch::park: a device login replaces the one its bucket holds.
  pure def parkMem(m0: Mem, h: int, r: int, budget: str, bucket: int, t: int): (Mem, bool) =
    val m1 = sweep(m0, t)
    val m2 = if (bucket > 0) m1.logins.keys().filter(x => m1.logins.get(x).bucket == bucket)
                               .fold(m1, (acc, x) => removeLogin(acc, x))
             else m1
    val ch = charge(m2, budget, bucket, LOGIN)
    if (ch._2 == "") (m2, false)
    else ({ ...ch._1, logins: ch._1.logins.put(h, { rec: r, expiresAt: t + LOGIN_WINDOW, pool: ch._2, bucket: bucket }) }, true)

  // ---------------------------------------------------------------------
  // Derived
  // ---------------------------------------------------------------------

  pure val NO_PASS: Pass = { id: 0, rec: 0, expiresAt: 0 }
  pure val NO_KEYRING: Keyring = { version: 0, changes: Set(), gen: 0, rec: 0 }
  pure val NO_CALL: Call = { kind: "none", stage: "", rec: 0, now: 0, budget: "", bucket: 0, handle: 0, at: 0 }
  pure val IDLE: Client = {
    pc: "idle", shown: "", tries: 0, handle: 0, token: 0, pass: NO_PASS,
    change: 0, kver: 0, kchanges: Set(), kgen: 0, ktries: 0, watermark: 0,
  }

  /// AccountLedger::live_session: the token's session lives and so does the account.
  def live(sid: int): bool = rec != 0 and sessions.keys().contains(sid) and sessions.get(sid).expiresAt > now
  def idle(c: str): bool = cli.get(c).pc == "idle" and calls.get(c).kind == "none"
  action setCli(c: str, v: Client): bool = cli' = cli.set(c, v)
  def show(c: str, what: str): Client = { ...cli.get(c), pc: "idle", shown: what }

  /// The session that expires first, the lowest token on a tie (the code
  /// takes the lowest digest).
  pure def earliest(s: int -> Session): int =
    s.keys().fold(-1, (best, x) =>
      if (best == -1) x
      else if (s.get(x).expiresAt < s.get(best).expiresAt or (s.get(x).expiresAt == s.get(best).expiresAt and x < best)) x
      else best)

  // ---------------------------------------------------------------------
  // Initial state and frames
  // ---------------------------------------------------------------------

  action init = all {
    rec' = 0, keyring' = NO_KEYRING, sessions' = Map(), mem' = EMPTY_MEM,
    calls' = CLIENTS.mapBy(_ => NO_CALL), cli' = CLIENTS.mapBy(_ => IDLE),
    nextRec' = 1, nextSid' = 1, nextHandle' = 1, nextPass' = 1, nextChange' = 1,
    now' = 0, evictions' = 0, lastPurge' = -1,
    owners' = Map(), khist' = Set(), admits' = List(), openedBy' = Set(), revoked' = Set(), revokedAt' = -1,
    closedHandles' = Set(), lostHandles' = Set(), saved' = Set(), errors' = Set(), notes' = Set(),
  }

  action keepStore = all { rec' = rec, keyring' = keyring, sessions' = sessions }
  action keepIds = all {
    nextRec' = nextRec, nextSid' = nextSid, nextHandle' = nextHandle, nextPass' = nextPass, nextChange' = nextChange,
  }
  action keepWorld = all { now' = now, evictions' = evictions, lastPurge' = lastPurge }
  action keepGhost = all {
    owners' = owners, khist' = khist, admits' = admits, openedBy' = openedBy, revoked' = revoked,
    revokedAt' = revokedAt, closedHandles' = closedHandles, lostHandles' = lostHandles, saved' = saved,
    errors' = errors, notes' = notes,
  }
  /// Everything but the store, the memory, the calls and the clients.
  action keepRest = all { keepIds, keepWorld, keepGhost }

  // ---------------------------------------------------------------------
  // Registration: registration_response (record, then admit), then register
  // ---------------------------------------------------------------------

  /// The record request: a taken name is refused before any budget.
  action regStart(c: str): bool = all {
    idle(c), cli.get(c).tries < MAX_TRIES,
    if (rec != 0) all { setCli(c, { ...show(c, "taken"), tries: cli.get(c).tries + 1 }), calls' = calls }
    else all {
      setCli(c, { ...cli.get(c), tries: cli.get(c).tries + 1, shown: "" }),
      calls' = calls.set(c, { ...NO_CALL, kind: "register", stage: "admit", budget: "registration", at: now }),
    },
    keepStore, mem' = mem, keepRest,
  }

  /// The admit request; once admitted the device holds the OPRF answer.
  action regAdmit(c: str): bool = all {
    calls.get(c).kind == "register", calls.get(c).stage == "admit",
    val r = admitMem(mem, "registration", 0, now)
    all {
      mem' = r._1,
      calls' = calls.set(c, NO_CALL),
      setCli(c, if (r._2) { ...cli.get(c), pc: "registering" } else show(c, "throttled")),
      admits' = if (r._2) admits.append({ key: REG_KEY, at: now }) else admits,
      errors' = if (not(r._2) and r._3 == "room" and REG_RESERVE >= COUNTER) errors.union(Set("A4-registration")) else errors,
      keepStore, keepIds, keepWorld,
      owners' = owners, khist' = khist, openedBy' = openedBy, revoked' = revoked, revokedAt' = revokedAt,
      closedHandles' = closedHandles, lostHandles' = lostHandles, saved' = saved, notes' = notes,
    },
  }

  /// AccountLedger::enroll: never over a taken name, never over a keyring
  /// with no account (damage: refused).
  action enroll(c: str): bool = all {
    cli.get(c).pc == "registering", calls.get(c).kind == "none",
    if (rec != 0) all { setCli(c, show(c, "taken")), keepStore, keepIds, owners' = owners }
    else if (keyring.version > 0) all { setCli(c, show(c, "unavailable")), keepStore, keepIds, owners' = owners }
    else all {
      rec' = nextRec, keyring' = keyring, sessions' = sessions,
      owners' = owners.put(nextRec, person(c)),
      nextRec' = nextRec + 1, nextSid' = nextSid, nextHandle' = nextHandle, nextPass' = nextPass, nextChange' = nextChange,
      setCli(c, show(c, "registered")),
    },
    mem' = mem, calls' = calls, keepWorld,
    khist' = khist, admits' = admits, openedBy' = openedBy, revoked' = revoked, revokedAt' = revokedAt,
    closedHandles' = closedHandles, lostHandles' = lostHandles, saved' = saved, errors' = errors,
    notes' = if (rec == 0 and keyring.version == 0 and nextRec > 1 and owners.get(1) != person(c))
               notes.union(Set("nameChangedHands")) else notes,
  }

  // ---------------------------------------------------------------------
  // Login, KE1 -> KE2: begin_login (record, admit, park)
  // ---------------------------------------------------------------------

  /// The record request. A pass the relay recognises for this record (by
  /// the Gatekeeper's clock) spends the device's budget; anything else
  /// spends the account's shared one.
  action loginStart(c: str): bool = all {
    idle(c), cli.get(c).tries < MAX_TRIES,
    val p = cli.get(c).pass
    val passOk = and {
      p.id > 0, rec != 0, p.expiresAt > now, p.expiresAt <= now + PASS,
      p.rec == rec or MUTANT == "passIgnoresRecord",
    }
    all {
      calls' = calls.set(c, { ...NO_CALL, kind: "login", stage: "admit", rec: rec, at: now,
                              budget: if (passOk) "device" else "login", bucket: if (passOk) p.id else 0 }),
      setCli(c, { ...cli.get(c), tries: cli.get(c).tries + 1, shown: "" }),
      errors' = if (passOk and p.rec != rec) errors.union(Set("A5-pass")) else errors,
      keepStore, mem' = mem, keepIds, keepWorld,
      owners' = owners, khist' = khist, admits' = admits, openedBy' = openedBy, revoked' = revoked,
      revokedAt' = revokedAt, closedHandles' = closedHandles, lostHandles' = lostHandles, saved' = saved,
      notes' = notes,
    },
  }

  /// The admit request, on the budget the record request chose.
  action loginAdmit(c: str): bool = all {
    calls.get(c).kind == "login", calls.get(c).stage == "admit",
    val call = calls.get(c)
    val r = admitMem(mem, call.budget, call.bucket, now)
    val ownShare = mem.share.bucket == 0 or mem.share.bucket == call.bucket
    all {
      mem' = r._1,
      calls' = if (r._2) calls.set(c, { ...call, stage: "park" }) else calls.set(c, NO_CALL),
      setCli(c, if (r._2) cli.get(c) else show(c, "throttled")),
      admits' = if (r._2) admits.append({ key: keyOf(call.budget, call.bucket), at: now }) else admits,
      errors' = if (not(r._2) and r._3 == "room" and call.budget == "device" and ownShare
                    and DEV_RESERVE >= 2 * (COUNTER + LOGIN))
                  errors.union(Set("A4-device")) else errors,
      notes' = if (r._2 and call.budget == "device" and free(mem, "shared") < COUNTER + LOGIN)
                 notes.union(Set("deviceReserveSaves")) else notes,
      keepStore, keepIds, keepWorld,
      owners' = owners, khist' = khist, openedBy' = openedBy, revoked' = revoked, revokedAt' = revokedAt,
      closedHandles' = closedHandles, lostHandles' = lostHandles, saved' = saved,
    },
  }

  /// The park request, with a new handle and the login state sealed to the
  /// record read first. KE2 goes back; only a device whose person
  /// registered that record gets a KE3 out of it.
  action loginPark(c: str): bool = all {
    calls.get(c).kind == "login", calls.get(c).stage == "park",
    val call = calls.get(c)
    val r = parkMem(mem, nextHandle, call.rec, call.budget, call.bucket, now)
    val knows = call.rec != 0 and owners.get(call.rec) == person(c)
    all {
      mem' = r._1,
      nextHandle' = nextHandle + 1,
      calls' = calls.set(c, NO_CALL),
      setCli(c,
        if (not(r._2)) show(c, "full")
        else if (knows) { ...cli.get(c), pc: "ke2", handle: nextHandle }
        else show(c, "wrongPassword")),
      keepStore, nextRec' = nextRec, nextSid' = nextSid, nextPass' = nextPass, nextChange' = nextChange,
      keepWorld, keepGhost,
    },
  }

  // ---------------------------------------------------------------------
  // Login, KE3 -> session: finish_login (take, record, open)
  // ---------------------------------------------------------------------

  /// The take request: the login goes, live or not, and comes back only if
  /// it is still live.
  action finishTake(c: str): bool = all {
    cli.get(c).pc == "ke2", calls.get(c).kind == "none",
    val h = cli.get(c).handle
    val present = mem.logins.keys().contains(h)
    val l = if (present) mem.logins.get(h) else { rec: 0, expiresAt: 0, pool: "", bucket: 0 }
    val ok = present and (l.expiresAt > now or MUTANT == "takeExpired")
    all {
      mem' = removeLogin(mem, h),
      calls' = if (ok) calls.set(c, { ...NO_CALL, kind: "finish", stage: "record", rec: l.rec, handle: h, at: now })
               else calls,
      setCli(c, if (ok) { ...cli.get(c), pc: "finishing" } else show(c, "notAuthentic")),
      errors' = if (ok and l.expiresAt <= now) errors.union(Set("A2-late")) else errors,
      notes' = if (not(present) and lostHandles.contains(h)) notes.union(Set("restartMidLogin")) else notes,
      keepStore, keepIds, keepWorld,
      owners' = owners, khist' = khist, admits' = admits, openedBy' = openedBy, revoked' = revoked,
      revokedAt' = revokedAt, closedHandles' = closedHandles, lostHandles' = lostHandles, saved' = saved,
    },
  }

  /// The record request: the state opens only with the record it was sealed
  /// to (the name may have changed hands since KE2), then OPAQUE checks KE3.
  action finishRecord(c: str): bool = all {
    calls.get(c).kind == "finish", calls.get(c).stage == "record",
    val call = calls.get(c)
    val ok = rec != 0 and (rec == call.rec or MUTANT == "aadNoRecord")
    all {
      calls' = if (ok) calls.set(c, { ...call, stage: "open", now: rec }) else calls.set(c, NO_CALL),
      setCli(c, if (ok) cli.get(c) else show(c, "notAuthentic")),
      notes' = if (not(ok) and rec != 0 and rec != call.rec) notes.union(Set("handoverRefused")) else notes,
      keepStore, mem' = mem, keepIds, keepWorld,
      owners' = owners, khist' = khist, admits' = admits, openedBy' = openedBy, revoked' = revoked,
      revokedAt' = revokedAt, closedHandles' = closedHandles, lostHandles' = lostHandles, saved' = saved,
      errors' = errors,
    },
  }

  /// The open request (AccountLedger::open_session): only on the record read
  /// before; one past MAX_SESSIONS ends the session that expires first. The
  /// device gets its token and a new pass for that record.
  action finishOpen(c: str): bool = all {
    calls.get(c).kind == "finish", calls.get(c).stage == "open",
    val call = calls.get(c)
    val ok = rec != 0 and (rec == call.now or MUTANT == "openNoRecordCheck")
    val full = sessions.keys().size() >= MAX_SESSIONS
    val kept = if (full) without(sessions, earliest(sessions)) else sessions
    all {
      sessions' = if (ok) kept.put(nextSid, { expiresAt: now + SESSION, by: c, rec: call.now, handle: call.handle })
                  else sessions,
      nextSid' = nextSid + 1, nextPass' = if (ok) nextPass + 1 else nextPass,
      calls' = calls.set(c, NO_CALL),
      setCli(c, if (ok) { ...show(c, "signedIn"), token: nextSid,
                          pass: { id: nextPass, rec: call.now, expiresAt: call.at + PASS } }
                else show(c, "notAuthentic")),
      openedBy' = if (ok) openedBy.union(Set(call.handle)) else openedBy,
      errors' = if (ok and openedBy.contains(call.handle)) errors.union(Set("A2-twice")) else errors,
      notes' = notes
        .union(if (ok and full) Set("sessionEvicted") else Set())
        .union(if (ok and call.handle <= revokedAt) Set("loginAfterRevoke") else Set())
        .union(if (not(ok) and rec != 0 and rec != call.now) Set("openRaceRefused") else Set()),
      rec' = rec, keyring' = keyring, mem' = mem,
      nextRec' = nextRec, nextHandle' = nextHandle, nextChange' = nextChange, keepWorld,
      owners' = owners, khist' = khist, admits' = admits, revoked' = revoked, revokedAt' = revokedAt,
      closedHandles' = closedHandles, lostHandles' = lostHandles, saved' = saved,
    },
  }

  // ---------------------------------------------------------------------
  // Signing out and closing the account: one request each
  // ---------------------------------------------------------------------

  /// close_session: the session goes, live or expired. Never refused.
  action signOut(c: str): bool = all {
    idle(c), cli.get(c).token > 0,
    sessions' = without(sessions, cli.get(c).token),
    setCli(c, { ...show(c, "signedOut"), token: 0 }),
    rec' = rec, keyring' = keyring, mem' = mem, calls' = calls, keepRest,
  }

  /// close_sessions: every session of the account behind a live one.
  action signOutAll(c: str): bool = all {
    idle(c), cli.get(c).token > 0,
    val t = cli.get(c).token
    if (live(t)) all {
      val ended = if (MUTANT == "closeOne") Set(t) else sessions.keys()
      all {
        sessions' = sessions.keys().exclude(ended).mapBy(s => sessions.get(s)),
        revoked' = revoked.union(sessions.keys()), revokedAt' = nextHandle - 1,
        setCli(c, { ...show(c, "signedOutEverywhere"), token: 0 }),
        notes' = notes
          .union(if (cli.get("m").token > 0 and ended.contains(cli.get("m").token) and c != "m")
                   Set("stolenRevoked") else Set())
          .union(if (sessions.keys().size() >= 2) Set("revokedOthers") else Set()),
      },
    } else all {
      sessions' = sessions, revoked' = revoked, revokedAt' = revokedAt,
      setCli(c, show(c, "unauthorized")), notes' = notes,
    },
    rec' = rec, keyring' = keyring, mem' = mem, calls' = calls, keepIds, keepWorld,
    owners' = owners, khist' = khist, admits' = admits, openedBy' = openedBy,
    closedHandles' = closedHandles, lostHandles' = lostHandles, saved' = saved, errors' = errors,
  }

  /// close_account: the record, the keyring and every session in one step,
  /// then the logins in memory. The device drops its pass.
  action closeAccount(c: str): bool = all {
    idle(c), cli.get(c).token > 0,
    if (live(cli.get(c).token)) all {
      rec' = 0, sessions' = Map(),
      keyring' = if (MUTANT == "closeKeepsKeyring") keyring else NO_KEYRING,
      mem' = mem.logins.keys().fold(mem, (acc, h) => removeLogin(acc, h)),
      closedHandles' = closedHandles.union(mem.logins.keys()),
      setCli(c, { ...show(c, "closed"), token: 0, pass: NO_PASS }),
    } else all {
      keepStore, mem' = mem, closedHandles' = closedHandles, setCli(c, show(c, "unauthorized")),
    },
    calls' = calls, keepIds, keepWorld,
    owners' = owners, khist' = khist, admits' = admits, openedBy' = openedBy, revoked' = revoked,
    revokedAt' = revokedAt, lostHandles' = lostHandles, saved' = saved, errors' = errors, notes' = notes,
  }

  /// Mallory copies a live token of alice's.
  action steal(v: str): bool = all {
    cli.get("m").token == 0, cli.get(v).token > 0, live(cli.get(v).token), cli.get("m").pc == "idle",
    setCli("m", { ...cli.get("m"), token: cli.get(v).token }),
    keepStore, mem' = mem, calls' = calls, keepRest,
  }

  // ---------------------------------------------------------------------
  // The keyring: web/src/lib/account.ts update() over keyring / store_keyring
  // ---------------------------------------------------------------------

  /// A device starts a change to the keyring.
  action kStart(c: str): bool = all {
    idle(c), cli.get(c).token > 0, nextChange <= MAX_WRITES,
    setCli(c, { ...cli.get(c), pc: "reading", shown: "", change: nextChange, ktries: 0 }),
    nextChange' = nextChange + 1,
    nextRec' = nextRec, nextSid' = nextSid, nextHandle' = nextHandle, nextPass' = nextPass,
    keepStore, mem' = mem, calls' = calls, keepWorld, keepGhost,
  }

  /// The keyring request. A hostile Worker may serve any keyring stored for
  /// this record; the device refuses one older than it has seen.
  action kRead(c: str): bool = all {
    cli.get(c).pc == "reading",
    val s = cli.get(c)
    if (not(live(s.token))) all { setCli(c, show(c, "unauthorized")), errors' = errors }
    else
      val served = if (HOSTILE) khist.filter(k => k.rec == rec and k.version <= keyring.version).union(Set(keyring))
                   else Set(keyring)
      nondet k = served.oneOf()
      val rolledBack = k.gen < s.watermark
      if (rolledBack and MUTANT != "noWatermark") all { setCli(c, show(c, "rolledBack")), errors' = errors }
      else all {
        setCli(c, { ...s, pc: "storing", kver: k.version, kchanges: k.changes, kgen: k.gen }),
        errors' = if (rolledBack) errors.union(Set("A8")) else errors,
      },
    keepStore, mem' = mem, calls' = calls, keepIds, keepWorld,
    owners' = owners, khist' = khist, admits' = admits, openedBy' = openedBy, revoked' = revoked,
    revokedAt' = revokedAt, closedHandles' = closedHandles, lostHandles' = lostHandles, saved' = saved,
    notes' = notes,
  }

  /// store_keyring over the version read: a stale write is a Conflict, and
  /// the device reads again, up to TRIES attempts in all.
  action kStore(c: str): bool = all {
    cli.get(c).pc == "storing",
    val s = cli.get(c)
    if (not(live(s.token))) all {
      setCli(c, show(c, "unauthorized")), keyring' = keyring, khist' = khist, saved' = saved, notes' = notes,
    } else if (keyring.version != s.kver and MUTANT != "noCas") all {
      setCli(c, if (s.ktries + 1 < TRIES) { ...s, pc: "reading", ktries: s.ktries + 1 } else show(c, "conflict")),
      keyring' = keyring, khist' = khist, saved' = saved, notes' = notes,
    } else
      val written = { version: keyring.version + 1, changes: s.kchanges.union(Set(s.change)), gen: s.kgen + 1, rec: rec }
      all {
        keyring' = written, khist' = khist.union(Set(written)), saved' = saved.union(Set((rec, s.change))),
        setCli(c, { ...show(c, "saved"), watermark: s.kgen + 1 }),
        notes' = if (s.ktries > 0) notes.union(Set("conflictRetried")) else notes,
      },
    rec' = rec, sessions' = sessions, mem' = mem, calls' = calls, keepIds, keepWorld,
    owners' = owners, admits' = admits, openedBy' = openedBy, revoked' = revoked, revokedAt' = revokedAt,
    closedHandles' = closedHandles, lostHandles' = lostHandles, errors' = errors,
  }

  // ---------------------------------------------------------------------
  // The environment
  // ---------------------------------------------------------------------

  /// The cron's purge_expired: expired sessions, then the memory.
  action purge = all {
    sessions' = sessions.keys().filter(s => sessions.get(s).expiresAt > now).mapBy(s => sessions.get(s)),
    mem' = sweep(mem, now),
    lastPurge' = now,
    rec' = rec, keyring' = keyring, calls' = calls, cli' = cli, keepIds,
    now' = now, evictions' = evictions, keepGhost,
  }

  action tick(d: int): bool = all {
    now' = now + d,
    keepStore, mem' = mem, calls' = calls, cli' = cli, keepIds, evictions' = evictions, lastPurge' = lastPurge,
    keepGhost,
  }

  /// The object restarts (a deploy, a crash): its storage stays, its memory
  /// is gone. The Worker's calls go on with their next request.
  action evict = all {
    evictions < MAX_EVICTIONS,
    mem' = EMPTY_MEM,
    evictions' = evictions + 1,
    lostHandles' = lostHandles.union(mem.logins.keys()),
    keepStore, calls' = calls, cli' = cli, keepIds, now' = now, lastPurge' = lastPurge,
    owners' = owners, khist' = khist, admits' = admits, openedBy' = openedBy, revoked' = revoked,
    revokedAt' = revokedAt, closedHandles' = closedHandles, saved' = saved, errors' = errors, notes' = notes,
  }

  // ---------------------------------------------------------------------
  // Steps
  // ---------------------------------------------------------------------

  pure val KINDS = Set("register", "login", "out", "keyring")

  /// One step of the given clients, doing the given kinds of things.
  action stepWith(actors: Set[str], kinds: Set[str], jumps: Set[int], chaos: bool): bool = any {
    nondet c = actors.oneOf() any {
      all { kinds.contains("register"), any { regStart(c), regAdmit(c), enroll(c) } },
      all { kinds.contains("login"), any {
        loginStart(c), loginAdmit(c), loginPark(c), finishTake(c), finishRecord(c), finishOpen(c),
      } },
      all { kinds.contains("out"), any { signOut(c), signOutAll(c), closeAccount(c) } },
      all { kinds.contains("keyring"), any { kStart(c), kRead(c), kStore(c) } },
    },
    all { actors.contains("m"), kinds.contains("out"), nondet v = VICTIMS.oneOf() steal(v) },
    purge,
    nondet d = jumps.oneOf() tick(d),
    all { chaos, evict },
  }

  /// The whole model: what quint verify explores.
  action step = stepWith(CLIENTS, KINDS, JUMPS, true)

  // Restrictions of `step` for simulation only: fewer clients or kinds of
  // request, and seconds that pass slowly against them, so that deep
  // interleavings happen.
  /// Nothing restarts, seconds pass.
  action stepCalm = stepWith(CLIENTS, KINDS, Set(1, 10), false)
  /// alice and bob register, sign in and out: the name changes hands.
  action stepHandOver = stepWith(Set("d1", "d2", "b"), Set("register", "login", "out"), Set(1, 10, 60), false)
  /// alice's two devices sign in and out.
  action stepDevices = stepWith(VICTIMS, Set("register", "login", "out"), Set(1, 60), false)
  /// alice's two devices keep the keyring.
  action stepKeys = stepWith(VICTIMS, Set("register", "login", "keyring"), Set(1, 60), false)
  /// Minutes pass: logins and attempt windows expire.
  action stepMinutes = stepWith(CLIENTS, KINDS, Set(1, 10, 29, 30, 59, 60, 61), false)
  /// Hours and days pass: hourly tallies, sessions and passes expire.
  action stepDays = stepWith(CLIENTS, KINDS, Set(1, 60, 3599, 3600, 43199, 43200, 7776000), false)
  /// The object restarts, a minute at most passes at once.
  action stepChaos = stepWith(CLIENTS, KINDS, Set(1, 10, 30, 59, 60, 61), true)
  /// One device signs in while the object restarts.
  action stepRestart = stepWith(Set("d1"), Set("register", "login"), Set(1), true)
  /// mallory guesses while the object restarts.
  action stepGuess = stepWith(Set("m"), Set("login"), Set(1), true)

  // ---------------------------------------------------------------------
  // Properties
  // ---------------------------------------------------------------------

  def inWindow(k: int, t: int, len: int): int =
    admits.select(a => a.key == k and a.at >= t and a.at < t + len).length()

  /// A1: every session is on the account's current record and was opened by
  /// a device of the person who registered that record: a KE3 made against
  /// one record never opens a session on another (the name may change
  /// hands between KE2 and KE3, or between the record read and the open).
  val A1_sessionBelongsToOwner: bool = sessions.keys().forall(s => and {
    rec != 0,
    sessions.get(s).rec == rec,
    owners.get(rec) == person(sessions.get(s).by),
  })

  /// A2: a login opens one session at most, and only while it lives.
  val A2_loginOnce: bool = not(errors.contains("A2-late")) and not(errors.contains("A2-twice"))

  /// A3: in any minute, a budget admits at most two windows' worth of
  /// attempts, and the shared login budget at most two tallies' worth in an
  /// hour, plus one more of each per restart (which forgets the counters:
  /// audit M1, accepted).
  def attemptsBoundedWith(slack: int): bool = admits.indices().forall(i =>
    val a = admits[i]
    and {
      inWindow(a.key, a.at, WINDOW) <= 2 * LIMIT + slack * LIMIT,
      a.key != LOGIN_KEY or inWindow(LOGIN_KEY, a.at, HOUR) <= 2 * HOURLY + slack * HOURLY,
    })
  val A3_attemptsBounded: bool = attemptsBoundedWith(evictions)

  /// A4: guesses fill only the shared pool: the registration reserve holds
  /// registration counters only and the device reserve device charges only,
  /// so a registration, or a device whose bucket holds (or may take) the
  /// account's share, is never refused for room.
  val A4_reservesHold: bool = and {
    mem.logins.keys().forall(h => mem.logins.get(h).pool != "reg"
                                  and (mem.logins.get(h).pool != "dev" or mem.logins.get(h).bucket > 0)),
    mem.counters.keys().forall(k => (mem.counters.get(k).pool != "reg" or k == REG_KEY)
                                    and (mem.counters.get(k).pool != "dev" or k > 0)),
    not(errors.contains("A4-registration")), not(errors.contains("A4-device")),
  }

  /// A5: closing an account leaves nothing of it: no session, no keyring,
  /// no login parked before; the next owner of the name starts from no
  /// keyring, and a pass of an earlier record never spends a device budget.
  val A5_closeIsTotal: bool = and {
    rec == 0 implies (sessions.keys().size() == 0 and keyring.version == 0),
    keyring.version > 0 implies keyring.rec == rec,
    closedHandles.intersect(mem.logins.keys()).size() == 0,
    not(errors.contains("A5-pass")),
  }

  /// A6: after a sign-out everywhere, no session from before it lives on,
  /// a stolen token's included.
  val A6_revocationSticks: bool = revoked.intersect(sessions.keys()).size() == 0

  /// A7: a change a device saw stored stays in the keyring while the record
  /// it was stored under is the account's.
  val A7_noLostKeyringWrite: bool = saved.forall(p => p._1 != rec or keyring.changes.contains(p._2))

  /// A8: a device never builds on a keyring older than one it has seen.
  val A8_rollbackDetected: bool = not(errors.contains("A8"))

  /// L1: a purge leaves nothing expired behind, in the store or in memory.
  val L1_converges: bool = lastPurge == now implies and {
    sessions.keys().forall(s => sessions.get(s).expiresAt > now),
    sweep(mem, now) == mem,
  }

  val safety: bool = and {
    A1_sessionBelongsToOwner, A2_loginOnce, A3_attemptsBounded, A4_reservesHold,
    A5_closeIsTotal, A6_revocationSticks, A7_noLostKeyringWrite, A8_rollbackDetected,
  }
  val all_properties: bool = safety and L1_converges

  // Witnesses: each must be violated somewhere, so no property above holds
  // only because its scenario never happens.
  val W_signedIn: bool = sessions.keys().size() == 0
  val W_handoverRefused: bool = not(notes.contains("handoverRefused"))
  val W_nameChangedHands: bool = not(notes.contains("nameChangedHands") and sessions.keys().size() > 0)
  val W_loginAfterRevoke: bool = not(notes.contains("loginAfterRevoke"))
  val W_openRaceRefused: bool = not(notes.contains("openRaceRefused"))
  val W_revokedOthers: bool = not(notes.contains("revokedOthers"))
  val W_stolenRevoked: bool = not(notes.contains("stolenRevoked"))
  val W_conflictRetried: bool = not(notes.contains("conflictRetried"))
  val W_rollbackRefused: bool = CLIENTS.forall(c => cli.get(c).shown != "rolledBack")
  val W_throttled: bool = cli.get("m").shown != "throttled"
  val W_restartMidLogin: bool = not(notes.contains("restartMidLogin"))
  val W_deviceReserveSaves: bool = not(notes.contains("deviceReserveSaves"))
  val W_sessionEvicted: bool = not(notes.contains("sessionEvicted"))
  val W_converged: bool = not(and {
    lastPurge == now, nextSid > 1, sessions.keys().size() == 0, mem == EMPTY_MEM,
    CLIENTS.forall(c => calls.get(c).kind == "none"),
  })

  // Known limit: a restart forgets the counters, so a guesser gets a fresh
  // window while the old one still runs (audit M1). Without the restarts'
  // slack A3 must fail in an instance that restarts.
  val K_restartResets: bool = attemptsBoundedWith(0)
}

/// The real system, as the MBT replays it: the real pools, hourly cap and
/// session limit; one attempt a minute per budget so that the limit is hit.
module accounts_volatile_do_main {
  import accounts_volatile_do(
    LIMIT = 1, HOURLY = 60, MAX_SESSIONS = 16, SHARED = 131072, REG_RESERVE = 8192, DEV_RESERVE = 65536,
    MAX_TRIES = 3, MAX_WRITES = 3, MAX_EVICTIONS = 1, HOSTILE = false, MUTANT = "none"
  ).*
}

/// A hostile Worker serves old keyrings.
module accounts_volatile_do_hostile {
  import accounts_volatile_do(
    LIMIT = 1, HOURLY = 60, MAX_SESSIONS = 16, SHARED = 131072, REG_RESERVE = 8192, DEV_RESERVE = 65536,
    MAX_TRIES = 3, MAX_WRITES = 4, MAX_EVICTIONS = 0, HOSTILE = true, MUTANT = "none"
  ).*
}

/// Small pools, an hourly cap and a session limit the runs can reach
/// (simulation only: the real ones are far larger).
module accounts_volatile_do_tight {
  import accounts_volatile_do(
    LIMIT = 2, HOURLY = 3, MAX_SESSIONS = 2, SHARED = 8, REG_RESERVE = 2, DEV_RESERVE = 8,
    MAX_TRIES = 5, MAX_WRITES = 2, MAX_EVICTIONS = 1, HOSTILE = false, MUTANT = "none"
  ).*
}

/// Known limit: two restarts within a minute give a guesser three windows
/// of attempts at once. K_restartResets must fail here.
module accounts_volatile_do_restarts {
  import accounts_volatile_do(
    LIMIT = 1, HOURLY = 60, MAX_SESSIONS = 16, SHARED = 131072, REG_RESERVE = 8192, DEV_RESERVE = 65536,
    MAX_TRIES = 3, MAX_WRITES = 0, MAX_EVICTIONS = 2, HOSTILE = false, MUTANT = "none"
  ).*
}

/// A smaller instance for Apalache.
module accounts_volatile_do_small {
  import accounts_volatile_do(
    LIMIT = 1, HOURLY = 2, MAX_SESSIONS = 2, SHARED = 8, REG_RESERVE = 2, DEV_RESERVE = 8,
    MAX_TRIES = 2, MAX_WRITES = 1, MAX_EVICTIONS = 1, HOSTILE = true, MUTANT = "none"
  ).*
}
