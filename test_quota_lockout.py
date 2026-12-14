#!/usr/bin/env python3
"""
Regression test: a stranger who knows only a recipient's public key must not
be able to lock that recipient's inbox.

The per-recipient quota (gossip.check_recipient_quota and the atomic
re-check in gossip.insert_message_and_maybe_gossip) counts every stored row
for a recipient_id, whoever sent it. recipient_id used to be
HMAC(recipient_pubkey, UTC day), and a public key is public by design, so a
stranger with a handful of throwaway keypairs could fill today's inbox with
valid, long-TTL messages; every legitimate sender then got
"429 recipient storage quota exceeded" until the next UTC day.

recipient_id is now keyed on an inbox secret that only holders of the
recipient's address know (protocol.py § Secret Inbox Addresses). Strangers
can still flood the id they CAN compute from the public key, but it is not
the victim's inbox.

This drives the real relay.RelayHandler over loopback TCP (Windows has no
AF_UNIX; the handler only depends on the server attributes relay.main sets).
The rate limiter is set high so the quota is the only thing that can answer
429.
"""

import base64
import hashlib
import hmac
import http.server
import json
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT))

import client
import protocol
import ratelimit
import relay
from cryptography.hazmat.primitives.asymmetric import rsa

QUOTA_MAX_MESSAGES = 5
QUOTA_MAX_BYTES = 50 * 1024 * 1024
# Close to the relay's max TTL: junk that stays for the whole retention window.
ATTACK_TTL_SECONDS = relay.DEFAULT_MAX_TTL_SECONDS - 3600

FAILURES = []


def check(name, cond):
    if cond:
        print(f"  PASS  {name}")
    else:
        print(f"  FAIL  {name}")
        FAILURES.append(name)


def new_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def pub_b64(priv):
    return client.pubkey_to_b64(priv.public_key())


def today():
    return protocol.day_bucket(datetime.now(timezone.utc))


def address_of(priv):
    """What the recipient hands to a contact in person (e.g. as a QR code)."""
    return client.my_address(priv)


def real_inbox_id(address):
    pub_der, secret = protocol.parse_address(address)
    return protocol.inbox_recipient_id(protocol.inbox_day_key(secret, today()), pub_der)


def stranger_inbox_id(recipient_pub_b64):
    """The only id a stranger can derive from the public key alone (the old scheme)."""
    return hmac.new(base64.b64decode(recipient_pub_b64), today().encode(), hashlib.sha256).hexdigest()


def build_payload(sender_priv, recipient_pub_b64, recipient_id, message, ttl_seconds=3600):
    enc = client.encrypt_message(message, client.b64_to_pubkey(recipient_pub_b64))
    now = datetime.now(timezone.utc)
    payload = {
        "version": "1",
        "sender_pubkey": pub_b64(sender_priv),
        "recipient_id": recipient_id,
        "encrypted_key": enc["encrypted_key"],
        "nonce": enc["nonce"],
        "ciphertext": enc["ciphertext"],
        "timestamp": now.isoformat(),
        "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat(),
    }
    payload["signature"] = client.sign_payload(payload, sender_priv)
    return payload


def post(base_url, path, body):
    req = urllib.request.Request(
        base_url + path,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def stored_rows(db, recipient_id):
    with relay.DB_LOCK:
        return db.execute(
            "SELECT sender_pubkey FROM messages WHERE recipient_id = ?", (recipient_id,)
        ).fetchall()


def start_relay(db_path):
    db = relay.init_db(str(db_path))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), relay.RelayHandler)
    server.daemon_threads = True
    server.db = db
    server.gossip_ctx = None
    server.client_publish_limiter = ratelimit.RateLimiter(
        global_capacity=10_000,
        global_refill_per_second=ratelimit.per_minute(10_000),
        per_identity_capacity=10_000,
        per_identity_refill_per_second=ratelimit.per_minute(10_000),
    )
    server.recipient_quota_max_messages = QUOTA_MAX_MESSAGES
    server.recipient_quota_max_bytes = QUOTA_MAX_BYTES
    threading.Thread(target=server.serve_forever, daemon=True, name="relay").start()
    host, port = server.server_address
    return server, db, f"http://{host}:{port}"


def main() -> int:
    print("Quota lockout test (secret inbox addresses)")
    tmp = tempfile.TemporaryDirectory()
    server, db, base = start_relay(Path(tmp.name) / "relay.db")
    try:
        victim, legit, other_recipient = new_key(), new_key(), new_key()
        victim_pub = pub_b64(victim)
        victim_address = address_of(victim)
        victim_rid = real_inbox_id(victim_address)
        guessed_rid = stranger_inbox_id(victim_pub)

        print("\n[1] a contact holding the address reaches the victim normally")
        witness = build_payload(legit, victim_pub, victim_rid, "witness from a real contact")
        status, body = post(base, "/publish", witness)
        check("witness message from the contact is accepted (200)", status == 200)

        print("\n[2] strangers holding only the victim's public key flood what they can compute")
        check("the id a stranger can compute is not the victim's inbox id", guessed_rid != victim_rid)
        attacker_keys = [new_key() for _ in range(QUOTA_MAX_MESSAGES + 2)]
        statuses = []
        for i, k in enumerate(attacker_keys):
            junk = build_payload(k, victim_pub, guessed_rid, f"junk {i}", ttl_seconds=ATTACK_TTL_SECONDS)
            statuses.append(post(base, "/publish", junk)[0])
        check("the stranger's flood is still capped by the quota on the id it targets",
              statuses.count(200) == QUOTA_MAX_MESSAGES and statuses[-1] == 429)
        rows = stored_rows(db, victim_rid)
        print(f"        stored in the victim's real inbox today: {len(rows)} row(s)")
        check("none of the junk landed in the victim's real inbox",
              len(rows) == 1 and rows[0][0] == pub_b64(legit))

        print("\n[3] the contact sends again")
        second = build_payload(legit, victim_pub, victim_rid, "second message from a real contact")
        status, body = post(base, "/publish", second)
        print(f"        relay answered {status} {body}")
        check("the contact is still accepted after strangers flooded", status == 200)

        print("\n[4] invariants")
        status, body = post(base, "/fetch", {"ids": [victim_rid]})
        fetched = {m["signature"] for m in body.get("messages", [])} if status == 200 else set()
        check("the victim fetches both real messages and no junk",
              fetched == {witness["signature"], second["signature"]})

        other_pub = pub_b64(other_recipient)
        status, _ = post(base, "/publish", build_payload(
            legit, other_pub, real_inbox_id(address_of(other_recipient)), "hello W"))
        check("another recipient's inbox is unaffected (200)", status == 200)

        solo, target = new_key(), new_key()
        target_pub, target_rid = pub_b64(target), real_inbox_id(address_of(target))
        solo_statuses = [
            post(base, "/publish", build_payload(solo, target_pub, target_rid, f"flood {i}"))[0]
            for i in range(QUOTA_MAX_MESSAGES + 1)
        ]
        check("a sender holding the address still cannot store more than the quota",
              solo_statuses[-1] == 429 and len(stored_rows(db, target_rid)) == QUOTA_MAX_MESSAGES)
    finally:
        server.shutdown()
        server.server_close()
        db.close()
        tmp.cleanup()

    print("\n" + "=" * 60)
    if FAILURES:
        print(f"{len(FAILURES)} CHECK(S) FAILED:")
        for name in FAILURES:
            print(f"  - {name}")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
