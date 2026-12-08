#!/usr/bin/env bash
# Regenerates the ITF traces that crates/vault/tests/mbt_*.rs and
# crates/access-adapters/tests/mbt_*.rs replay against the real code, one
# folder per model. Each witness trace ends in a
# scenario worth replaying (a burned file, a claim that expires, a race for
# a request, a convergence after faults); the seeded runs are random walks.
set -euo pipefail
cd "$(dirname "$0")"
QUINT=${QUINT:-./node_modules/.bin/quint}   # npm ci --ignore-scripts first
BACKEND=${QUINT_BACKEND:-typescript}
rm -f traces/*/*.itf.json
mkdir -p traces/custody_r2_gc traces/pq_request_handshake traces/accounts_volatile_do

witness() { # spec instance step invariant name [steps]
  local out="traces/${1%.qnt}/$5.itf.json"
  $QUINT run --backend="$BACKEND" --mbt --main="$2" --step="$3" --invariant="$4" --max-samples=5000 \
    --max-steps="${6:-100}" --seed=7 --out-itf="$out" "$1" >/dev/null || true
  test -s "$out" || { echo "no trace for $5" >&2; exit 1; }
}

random() { # spec instance step seed
  $QUINT run --backend="$BACKEND" --mbt --main="$2" --step="$3" --invariant=all_properties \
    --max-samples=1 --max-steps=100 --seed="$4" --out-itf="traces/${1%.qnt}/random_$4.itf.json" "$1" >/dev/null
}

C=custody_r2_gc.qnt
witness $C custody_r2_gc_main stepCalm W_burnedFile burned_file
witness $C custody_r2_gc_main stepHours W_claimedThenExpired claim_expired
witness $C custody_r2_gc_main stepRevoke W_revokedWhileClaimed revoked_while_claimed
witness $C custody_r2_gc_main stepRevoke W_chunkReadDuringRevoke chunk_read_during_revoke
witness $C custody_r2_gc_main stepCalm W_readersRace readers_race
witness $C custody_r2_gc_main stepFaulty W_partialDelete partial_delete
witness $C custody_r2_gc_main stepFaulty W_cronDuringUpload cron_during_upload
witness $C custody_r2_gc_main stepChaos W_converged converged
witness $C custody_r2_gc_main stepCalm W_staleChunkRefused stale_chunk_refused
witness $C custody_r2_gc_secret stepCalm W_burned burned_secret
for seed in 1 2 3 4; do random $C custody_r2_gc_main stepChaos "$seed"; done

R=pq_request_handshake.qnt
witness $R pq_request_handshake_main stepCalm W_answered answered_file
witness $R pq_request_handshake_secret stepCalm W_recipientReads recipient_reads_secret
witness $R pq_request_handshake_main stepCalm W_raceLost race_lost
witness $R pq_request_handshake_main stepCalm W_answerRefused answer_refused
witness $R pq_request_handshake_main stepSlow W_lateRefused late_refused
witness $R pq_request_handshake_secret stepLossy W_maybeSent maybe_sent
witness $R pq_request_handshake_main stepMinutes W_abandonedCleaned abandoned_cleaned
witness $R pq_request_handshake_main stepLossy W_trusted404 trusted_404
witness $R pq_request_handshake_main stepCalm K_squatting squatting
witness $R pq_request_handshake_main stepMinutes W_converged converged
for seed in 1 2 3 4; do random $R pq_request_handshake_main stepChaos "$seed"; done

A=accounts_volatile_do.qnt
witness $A accounts_volatile_do_main stepCalm W_signedIn signed_in
witness $A accounts_volatile_do_main stepHandOver W_handoverRefused handover_refused
witness $A accounts_volatile_do_main stepHandOver W_nameChangedHands name_changed_hands
witness $A accounts_volatile_do_main stepDevices W_loginAfterRevoke login_after_revoke
witness $A accounts_volatile_do_main stepDevices W_openRaceRefused open_race_refused 150
witness $A accounts_volatile_do_main stepDevices W_revokedOthers revoked_others
witness $A accounts_volatile_do_main stepCalm W_stolenRevoked stolen_revoked
witness $A accounts_volatile_do_main stepKeys W_conflictRetried conflict_retried
witness $A accounts_volatile_do_hostile stepKeys W_rollbackRefused rollback_refused
witness $A accounts_volatile_do_main stepMinutes W_throttled throttled
witness $A accounts_volatile_do_main stepRestart W_restartMidLogin restart_mid_login
witness $A accounts_volatile_do_restarts stepGuess K_restartResets restart_resets
witness $A accounts_volatile_do_main stepDays W_converged converged
for seed in 1 2 3 4; do random $A accounts_volatile_do_main stepChaos "$seed"; done
ls -l traces/*
