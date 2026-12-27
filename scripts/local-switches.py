"""Fails when a wrangler.toml carries a switch meant for `wrangler dev` only,
anything of the database the relay no longer has, or a setting that breaks
what Sigylo promises.

VAULT_PLACEMENT (CLAUDE.md §3-ter) turns off the EU placement of the Durable
Objects. scripts/e2e.sh passes it on the command line; it must never be in the
file that ships. DB_TLS, LEGACY_VAULT and any `hyperdrive` table belonged to
the PostgreSQL the relay used to reach through Hyperdrive: none may come back.
The file is read with a TOML parser, so no spelling of the key slips through:
indented, quoted, dotted or in any table.

PROMISES are the settings the privacy notice and the terms rest on. Without
`jurisdiction` wrangler would quietly create a new bucket outside the EU and
publish a relay that finds no secret; with observability on, Cloudflare would
keep the requests we say nobody keeps. A change of any of them is written in
two places on purpose. A table not listed in TABLES fails too: log export, tail
workers and environments are new tables.

    python3 scripts/local-switches.py worker/wrangler.toml
"""

import sys
import tomllib

# For wrangler dev only.
LOCAL = {"VAULT_PLACEMENT"}
# The database that is gone, and its switches.
GONE = {"DB_TLS", "LEGACY_VAULT", "hyperdrive"}
SWITCHES = LOCAL | GONE

PROMISES = {
    # Data in the EU, sealed files only here.
    "r2_buckets": [{"binding": "CHUNKS", "bucket_name": "sigylo-chunks", "jurisdiction": "eu"}],
    # No request is logged or exported.
    "observability": {"enabled": False},
    # One origin, ours.
    "workers_dev": False,
    "routes": [{"pattern": "sigylo.net", "custom_domain": True}],
    # Only what worker-build made is uploaded, never bundled next to the token.
    "main": "build/index.js",
    "no_bundle": True,
    # A name that is no file is a 404, not the page.
    "assets": {"directory": "../web/dist", "run_worker_first": ["/api/*"], "not_found_handling": "none"},
    # What expired is deleted.
    "triggers": {"crons": ["*/15 * * * *"]},
}
# The rest of what the file may hold. Of [vars] only the public canary.
TABLES = set(PROMISES) | {
    "name",
    "compatibility_date",
    "build",
    "durable_objects",
    "migrations",
    "ratelimits",
    "vars",
}
VARS = {"OPAQUE_CANARY"}


def found(node, path=()):
    if isinstance(node, dict):
        for key, value in node.items():
            if key in SWITCHES:
                yield ".".join(path + (key,))
            yield from found(value, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from found(value, path + (str(index),))


def broken(config):
    for key, promised in PROMISES.items():
        if config.get(key) != promised:
            yield f"{key} is {config.get(key)!r}, not {promised!r}: it carries a promise to users (see PROMISES in scripts/local-switches.py)"
    for key in sorted(set(config) - TABLES):
        yield f"{key} is not a setting this relay is known to need (see TABLES in scripts/local-switches.py)"
    for key in sorted(set(config.get("vars", {})) - VARS):
        yield f"vars.{key}: only {', '.join(sorted(VARS))} is published in clear"


def main(file):
    with open(file, "rb") as f:
        config = tomllib.load(f)
    keys = list(found(config))
    if keys:
        print(
            f"::error file={file}::{', '.join(keys)}: VAULT_PLACEMENT is for wrangler dev only;"
            " DB_TLS, LEGACY_VAULT and hyperdrive belong to the database the relay no longer has"
        )
        return 1
    problems = list(broken(config))
    for problem in problems:
        print(f"::error file={file}::{problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
