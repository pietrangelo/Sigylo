"""Fails unless the live R2 bucket keeps what Sigylo promises: every object
goes after 8 days, none before, and nobody reads the bucket but the Worker.

Nothing sealed outlives 7 days, so the 8-day rule is the backstop of the cron
(CLAUDE.md §3). A shorter rule would delete live secrets; a disabled one, or
one on a prefix, would keep dead ones.

    python3 -I scripts/check-r2.py rules lifecycle.json
    python3 -I scripts/check-r2.py private managed.json custom.json

The files are the answers of the Cloudflare API for the bucket: its lifecycle,
its r2.dev address and its custom domains. `rules` exits 3 when no rule deletes
objects yet, so that the deploy may add it, and 1 when what is there is wrong.
"""

import json
import sys

DAYS_8 = 8 * 86400
MISSING = 3


def result(path):
    with open(path, encoding="utf-8") as f:
        answer = json.load(f)
    if not isinstance(answer, dict) or answer.get("success") is not True or not isinstance(answer.get("result"), dict):
        raise ValueError(f"{path}: not an answer of the Cloudflare API")
    return answer["result"]


def rules(path):
    """The problems of the lifecycle rules, or None when none deletes objects."""
    # R2 gives every bucket a rule that aborts unfinished uploads: harmless.
    deleting = [rule for rule in result(path).get("rules") or [] if rule.get("deleteObjectsTransition")]
    if not deleting:
        return None
    # A rule that is off does nothing. Of the others none may delete earlier,
    # whatever its prefix, and one has to cover the whole bucket: an equal rule
    # beside it, or a later one, changes nothing.
    problems, whole = [], False
    for rule in deleting:
        if rule.get("enabled") is not True:
            continue
        condition = rule["deleteObjectsTransition"].get("condition") or {}
        age = condition.get("maxAge")
        if condition.get("type") != "Age" or age < DAYS_8:
            problems.append(f"rule {rule.get('id')} deletes on {condition}, not after 8 days")
        elif age == DAYS_8 and not (rule.get("conditions") or {}).get("prefix"):
            whole = True
    if not whole:
        names = ", ".join(str(rule.get("id")) for rule in deleting)
        problems.append(f"no rule that is on deletes every object after 8 days (there are: {names})")
    return problems


def private(managed, custom):
    if result(managed).get("enabled") is not False:
        yield "the bucket answers on its public r2.dev address: turn it off"
    domains = result(custom).get("domains")
    if domains != []:
        yield f"the bucket has custom domains ({domains}): remove them"


def main(argv):
    try:
        if argv[0] == "rules":
            problems = rules(argv[1])
            if problems is None:
                print("no rule deletes objects yet")
                return MISSING
        else:
            problems = list(private(argv[1], argv[2]))
    except (OSError, ValueError, AttributeError, KeyError, TypeError) as error:
        problems = [f"cannot tell: {error}"]
    for problem in problems:
        print(f"::error::sigylo-chunks: {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
