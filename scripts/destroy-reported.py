"""Destroys a secret somebody reported, without ever holding its key.

    CLOUDFLARE_ACCOUNT_ID=... CLOUDFLARE_API_TOKEN=... \\
        python3 -I scripts/destroy-reported.py <id>

<id> is the 22 characters after /s/ in the link. What follows them is the key:
whoever reports a link is asked to leave it out, and this refuses to take it.

Opening a read-once secret destroys it. One kept until its expiry has no way
out for the operator, on purpose: a call that destroys any secret would be one
more thing to steal. So this opens it as anybody with the id can, which gives
only ciphertext, and deletes from R2 the objects with those very bytes, found
by their MD5 (R2's ETag). The token needs R2 read and write on this account.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

RELAY = "https://sigylo.net"
CLOUDFLARE = "https://api.cloudflare.com/client/v4"
AGENT = {"User-Agent": "sigylo-operator"}


def call(method, url, body=None, headers=None):
    """The reply's bytes, or None for a 404."""
    request = urllib.request.Request(url, data=body, method=method, headers={**AGENT, **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=60) as reply:
            return reply.read()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def digest(data):
    # Not a protection: R2 names the MD5 of an object's bytes its ETag.
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def kept(relay, secret):
    """The digests of a secret's sealed objects; empty when it is gone, or went by being opened."""
    here = f"{relay}/api/secrets/{secret}"
    reply = call("POST", f"{here}/open", b"")
    if reply is None:
        return set()
    opened = json.loads(reply)
    if opened["burned"]:
        return set()
    sealed = opened["payload"]
    digests = {digest(base64.urlsafe_b64decode(sealed + "=" * (-len(sealed) % 4)))}
    for index in range(opened.get("chunks") or 0):
        chunk = call("POST", f"{here}/chunks/{index}/open", b'{"claim":null}', {"Content-Type": "application/json"})
        if chunk is not None:
            digests.add(digest(chunk))
    return digests


def bucket_objects(bucket, headers):
    cursor = ""
    while True:
        page = json.loads(call("GET", f"{bucket}/objects?per_page=1000&cursor={urllib.parse.quote(cursor)}", None, headers))
        yield from page["result"]
        info = page.get("result_info") or {}
        cursor = info.get("cursor") or ""
        if not cursor or info.get("is_truncated") is False:
            return


def main():
    parser = argparse.ArgumentParser(description="Destroys a reported secret.")
    parser.add_argument("id")
    parser.add_argument("--relay", default=RELAY)
    parser.add_argument("--cloudflare", default=CLOUDFLARE)
    options = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_-]{22}", options.id):
        sys.exit("give only the 22 characters after /s/: what follows them is the key")
    digests = kept(options.relay, options.id)
    if digests:
        account, token = (os.environ[name] for name in ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN"))
        bucket = f"{options.cloudflare}/accounts/{account}/r2/buckets/sigylo-chunks"
        headers = {"Authorization": f"Bearer {token}", "cf-r2-jurisdiction": "eu"}
        doomed = [o["key"] for o in bucket_objects(bucket, headers) if o["etag"].strip('"') in digests]
        for key in doomed:
            call("DELETE", f"{bucket}/objects/{urllib.parse.quote(key, safe='')}", None, headers)
        print(f"deleted {len(doomed)} of {len(digests)} objects")
        if kept(options.relay, options.id):
            sys.exit("the secret still opens")
    print("gone: the link opens nothing")


if __name__ == "__main__":
    main()
