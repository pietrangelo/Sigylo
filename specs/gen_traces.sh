#!/usr/bin/env bash
# Regenerates the ITF traces that crates/vault/tests/mbt_custody_r2_gc.rs
# replays against the real vault. Each witness trace ends in a scenario
# worth replaying (a burned file, a claim that expires, a revocation while
# claimed, a convergence after faults); the seeded runs are random walks.
set -euo pipefail
cd "$(dirname "$0")"
QUINT=${QUINT:-./node_modules/.bin/quint}   # npm ci --ignore-scripts first
BACKEND=${QUINT_BACKEND:-typescript}
rm -f traces/*.itf.json

witness() { # instance step invariant name
  $QUINT run --backend="$BACKEND" --mbt --main="$1" --step="$2" --invariant="$3" --max-samples=5000 \
    --max-steps=100 --seed=7 --out-itf="traces/$4.itf.json" custody_r2_gc.qnt >/dev/null || true
  test -s "traces/$4.itf.json" || { echo "no trace for $4" >&2; exit 1; }
}
witness custody_r2_gc_main stepCalm W_burnedFile burned_file
witness custody_r2_gc_main stepHours W_claimedThenExpired claim_expired
witness custody_r2_gc_main stepRevoke W_revokedWhileClaimed revoked_while_claimed
witness custody_r2_gc_main stepRevoke W_chunkReadDuringRevoke chunk_read_during_revoke
witness custody_r2_gc_main stepCalm W_readersRace readers_race
witness custody_r2_gc_main stepFaulty W_partialDelete partial_delete
witness custody_r2_gc_main stepFaulty W_cronDuringUpload cron_during_upload
witness custody_r2_gc_main stepChaos W_converged converged
witness custody_r2_gc_main stepCalm W_staleChunkRefused stale_chunk_refused
witness custody_r2_gc_secret stepCalm W_burned burned_secret

for seed in 1 2 3 4; do
  $QUINT run --backend="$BACKEND" --mbt --main=custody_r2_gc_main --step=stepChaos --invariant=all_properties \
    --max-samples=1 --max-steps=100 --seed="$seed" --out-itf="traces/random_$seed.itf.json" \
    custody_r2_gc.qnt >/dev/null
done
ls -l traces
