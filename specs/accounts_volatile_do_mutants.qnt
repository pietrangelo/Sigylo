// -*- mode: Bluespec; -*-
//
// One injected bug per module, each a guard the code relies on. check.sh
// requires every one to break the property named, so the properties of
// accounts_volatile_do.qnt are strong enough to see it.

/// The login state is sealed without the record in its AAD: a KE3 made
/// against the old owner's record opens on the new owner's account.
module m1_aadNoRecord {
  import accounts_volatile_do(
    LIMIT = 1, HOURLY = 60, MAX_SESSIONS = 16, SHARED = 131072, REG_RESERVE = 8192, DEV_RESERVE = 65536,
    MAX_TRIES = 3, MAX_WRITES = 0, MAX_EVICTIONS = 0, HOSTILE = false, MUTANT = "aadNoRecord"
  ).* from "./accounts_volatile_do"
}

/// open_session opens on the account without checking its record.
module m2_openNoRecordCheck {
  import accounts_volatile_do(
    LIMIT = 1, HOURLY = 60, MAX_SESSIONS = 16, SHARED = 131072, REG_RESERVE = 8192, DEV_RESERVE = 65536,
    MAX_TRIES = 3, MAX_WRITES = 0, MAX_EVICTIONS = 0, HOSTILE = false, MUTANT = "openNoRecordCheck"
  ).* from "./accounts_volatile_do"
}

/// take_login hands back a login whose window has ended.
module m3_takeExpired {
  import accounts_volatile_do(
    LIMIT = 1, HOURLY = 60, MAX_SESSIONS = 16, SHARED = 131072, REG_RESERVE = 8192, DEV_RESERVE = 65536,
    MAX_TRIES = 3, MAX_WRITES = 0, MAX_EVICTIONS = 0, HOSTILE = false, MUTANT = "takeExpired"
  ).* from "./accounts_volatile_do"
}

/// An attempt counter's window lasts a second, not a minute.
module m4_shortWindow {
  import accounts_volatile_do(
    LIMIT = 1, HOURLY = 60, MAX_SESSIONS = 16, SHARED = 131072, REG_RESERVE = 8192, DEV_RESERVE = 65536,
    MAX_TRIES = 3, MAX_WRITES = 0, MAX_EVICTIONS = 0, HOSTILE = false, MUTANT = "shortWindow"
  ).* from "./accounts_volatile_do"
}

/// The hourly cap of the shared login budget is never checked.
module m5_noHourly {
  import accounts_volatile_do(
    LIMIT = 2, HOURLY = 1, MAX_SESSIONS = 16, SHARED = 131072, REG_RESERVE = 8192, DEV_RESERVE = 65536,
    MAX_TRIES = 4, MAX_WRITES = 0, MAX_EVICTIONS = 0, HOSTILE = false, MUTANT = "noHourly"
  ).* from "./accounts_volatile_do"
}

/// Guesses on the shared budget are charged to the device reserve first.
module m6_loginInDeviceReserve {
  import accounts_volatile_do(
    LIMIT = 2, HOURLY = 3, MAX_SESSIONS = 2, SHARED = 8, REG_RESERVE = 2, DEV_RESERVE = 8,
    MAX_TRIES = 5, MAX_WRITES = 0, MAX_EVICTIONS = 0, HOSTILE = false, MUTANT = "loginInDeviceReserve"
  ).* from "./accounts_volatile_do"
}

/// A device pass is not bound to the record: a pass of the name's earlier
/// owner spends the new owner's device budget.
module m7_passIgnoresRecord {
  import accounts_volatile_do(
    LIMIT = 1, HOURLY = 60, MAX_SESSIONS = 16, SHARED = 131072, REG_RESERVE = 8192, DEV_RESERVE = 65536,
    MAX_TRIES = 3, MAX_WRITES = 0, MAX_EVICTIONS = 0, HOSTILE = false, MUTANT = "passIgnoresRecord"
  ).* from "./accounts_volatile_do"
}

/// close_account leaves the keyring behind.
module m8_closeKeepsKeyring {
  import accounts_volatile_do(
    LIMIT = 1, HOURLY = 60, MAX_SESSIONS = 16, SHARED = 131072, REG_RESERVE = 8192, DEV_RESERVE = 65536,
    MAX_TRIES = 3, MAX_WRITES = 2, MAX_EVICTIONS = 0, HOSTILE = false, MUTANT = "closeKeepsKeyring"
  ).* from "./accounts_volatile_do"
}

/// close_sessions ends only the session it is called with.
module m9_closeOne {
  import accounts_volatile_do(
    LIMIT = 1, HOURLY = 60, MAX_SESSIONS = 16, SHARED = 131072, REG_RESERVE = 8192, DEV_RESERVE = 65536,
    MAX_TRIES = 3, MAX_WRITES = 0, MAX_EVICTIONS = 0, HOSTILE = false, MUTANT = "closeOne"
  ).* from "./accounts_volatile_do"
}

/// store_keyring writes over any version.
module m10_noCas {
  import accounts_volatile_do(
    LIMIT = 1, HOURLY = 60, MAX_SESSIONS = 16, SHARED = 131072, REG_RESERVE = 8192, DEV_RESERVE = 65536,
    MAX_TRIES = 3, MAX_WRITES = 3, MAX_EVICTIONS = 0, HOSTILE = false, MUTANT = "noCas"
  ).* from "./accounts_volatile_do"
}

/// The device does not check its watermark: a hostile Worker's old keyring
/// is read and built on.
module m11_noWatermark {
  import accounts_volatile_do(
    LIMIT = 1, HOURLY = 60, MAX_SESSIONS = 16, SHARED = 131072, REG_RESERVE = 8192, DEV_RESERVE = 65536,
    MAX_TRIES = 3, MAX_WRITES = 4, MAX_EVICTIONS = 0, HOSTILE = true, MUTANT = "noWatermark"
  ).* from "./accounts_volatile_do"
}
