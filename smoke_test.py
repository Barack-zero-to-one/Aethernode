"""
AetherNode Smoke Tests

Fast, pure-logic validation of the crypto/protocol/relay-storage layer:
real RSA-2048 signing and verification, real AES-256-GCM encryption, real
on-disk SQLite (for the parts that need to observe actual file bytes), but
no sockets, no subprocesses, no Tor. This is what CI runs on every push,
on every supported OS, because it finishes in seconds rather than minutes.

The heavier, real-socket integration tests (simulate_partition.py,
stress_test_quota.py, stress_test_quota_multiday.py) require a POSIX host
for AF_UNIX and are run separately — see .github/workflows/ci.yml.

Run directly with:
    python smoke_test.py
"""
import base64
import json
import math
import os
import shutil
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT))

import relay
import gossip
import client
import protocol
from cryptography.hazmat.primitives.asymmetric import rsa

FAILURES = []
# Inbox secrets of the test identities that receive mail, keyed by base64
# public key, so helpers can address them the way a contact holding their
# address would (see protocol.py § Secret Inbox Addresses).
_TEST_SECRETS = {}


def check(name, cond):
    if cond:
        print(f"  PASS  {name}")
    else:
        print(f"  FAIL  {name}")
        FAILURES.append(name)


def build_signed_payload(sender_priv, recipient_pub_b64, message, ttl_seconds=3600, day_offset=0):
    """day_offset=0 means addressed with TODAY's inbox id (the normal case);
    a nonzero offset simulates a message that was actually addressed on a
    past day, for testing the multi-day fetch/delete logic."""
    if recipient_pub_b64.startswith(protocol.ADDRESS_PREFIX):
        pub_der, secret = protocol.parse_address(recipient_pub_b64)
        recipient_pub_b64 = base64.b64encode(pub_der).decode()
    else:
        pub_der, secret = base64.b64decode(recipient_pub_b64), _TEST_SECRETS[recipient_pub_b64]
    recipient_pub = client.b64_to_pubkey(recipient_pub_b64)
    enc = client.encrypt_message(message, recipient_pub)
    day = protocol.day_bucket(datetime.now(timezone.utc) - timedelta(days=day_offset))
    payload = {
        "version": "1",
        "sender_pubkey": client.pubkey_to_b64(sender_priv.public_key()),
        "recipient_id": protocol.inbox_recipient_id(protocol.inbox_day_key(secret, day), pub_der),
        "encrypted_key": enc["encrypted_key"],
        "nonce": enc["nonce"],
        "ciphertext": enc["ciphertext"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "expires_at": (datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)).isoformat(),
    }
    payload["signature"] = client.sign_payload(payload, sender_priv)
    return payload


def build_delete_payload(priv, target_signature, day_offset=0):
    """Owner-style v2 delete: carries the day_key of the day the message was
    addressed with (day_offset days ago) for priv's own inbox."""
    day = protocol.day_bucket(datetime.now(timezone.utc) - timedelta(days=day_offset))
    day_key = protocol.inbox_day_key(client.derive_inbox_secret(priv), day)
    return client._build_delete_payload(priv, target_signature, day_key)


def main() -> int:
    print("Generating test keypairs...")
    sender_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    recipient_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    attacker_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    recipient_pub_b64 = client.pubkey_to_b64(recipient_priv.public_key())
    recipient_pub_der = base64.b64decode(recipient_pub_b64)
    recipient_secret = client.derive_inbox_secret(recipient_priv)
    _TEST_SECRETS[recipient_pub_b64] = recipient_secret
    recipient_address = protocol.format_address(recipient_pub_der, recipient_secret)
    recipient_id = protocol.inbox_recipient_id(
        protocol.inbox_day_key(recipient_secret, protocol.day_bucket(datetime.now(timezone.utc))), recipient_pub_der)

    default_max_ttl = relay.DEFAULT_MAX_TTL_SECONDS

    # ─── 0. Rotating secret inbox identifiers ──────────────────────────────────────
    print("\n[0] inbox_recipient_id / inbox_day_key / day_bucket")

    today = protocol.day_bucket(datetime.now(timezone.utc))
    yesterday = protocol.day_bucket(datetime.now(timezone.utc) - timedelta(days=1))
    id_today = protocol.inbox_recipient_id(protocol.inbox_day_key(recipient_secret, today), recipient_pub_der)
    id_yesterday = protocol.inbox_recipient_id(protocol.inbox_day_key(recipient_secret, yesterday), recipient_pub_der)
    id_today_again = protocol.inbox_recipient_id(protocol.inbox_day_key(recipient_secret, today), recipient_pub_der)

    check("inbox id is deterministic for the same (pubkey, day)", id_today == id_today_again)
    check("inbox id differs across different days for the same recipient", id_today != id_yesterday)
    check("inbox id output is 64 hex chars (same shape as the static address it replaces)",
          len(id_today) == 64 and all(c in "0123456789abcdef" for c in id_today))

    other_pub_der = base64.b64decode(client.pubkey_to_b64(sender_priv.public_key()))
    check("inbox id differs across different pubkeys for the same day",
          protocol.inbox_recipient_id(protocol.inbox_day_key(recipient_secret, today), other_pub_der) != id_today)

    # ─── 1. TTL validation (_validate_publish_payload) ──────────────────────
    print("\n[1] TTL validation (_validate_publish_payload)")
    relay._MIN_TTL_SECONDS = 60
    relay._MAX_TTL_SECONDS = default_max_ttl

    good = build_signed_payload(sender_priv, recipient_pub_b64, "hello", ttl_seconds=3600)
    check("valid TTL (1h) accepted", relay._validate_publish_payload(good) is None)

    too_short = build_signed_payload(sender_priv, recipient_pub_b64, "hello", ttl_seconds=5)
    err = relay._validate_publish_payload(too_short)
    check("TTL below MIN_TTL rejected", err is not None and "expires_at" in err)

    too_long = build_signed_payload(sender_priv, recipient_pub_b64, "hello", ttl_seconds=99 * 24 * 3600)
    err = relay._validate_publish_payload(too_long)
    check("TTL above MAX_TTL rejected", err is not None and "expires_at" in err)

    missing_field = dict(good)
    del missing_field["expires_at"]
    err = relay._validate_publish_payload(missing_field)
    check("missing expires_at rejected", err is not None and "Missing fields" in err)

    tampered = dict(good)
    tampered["expires_at"] = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    err = relay._validate_publish_payload(tampered)
    check("tampered expires_at (breaks signature) rejected", err is not None)

    plus5 = timezone(timedelta(hours=5))
    non_utc = dict(good)
    non_utc["expires_at"] = (datetime.now(plus5) + timedelta(hours=1)).isoformat()
    non_utc["signature"] = client.sign_payload({k: v for k, v in non_utc.items() if k != "signature"}, sender_priv)
    err = relay._validate_publish_payload(non_utc)
    check("non-UTC offset expires_at (+05:00) rejected", err is not None and "UTC offset" in err)

    addressed_yesterday = build_signed_payload(sender_priv, recipient_pub_b64, "still valid",
                                                ttl_seconds=3600, day_offset=1)
    check("message addressed with yesterday's inbox id still validates",
          relay._validate_publish_payload(addressed_yesterday) is None)
    check("...and its recipient_id is indeed yesterday's, not today's",
          addressed_yesterday["recipient_id"] == id_yesterday)

    # ─── 2. Delete-request validation (_validate_delete_payload) ───────────
    print("\n[2] Delete-request validation (_validate_delete_payload)")

    del_payload = build_delete_payload(recipient_priv, good["signature"])
    check("valid delete payload accepted", relay._validate_delete_payload(del_payload) is None)

    del_bad_sig = dict(del_payload)
    del_bad_sig["target_signature"] = "tampered"
    err = relay._validate_delete_payload(del_bad_sig)
    check("tampered delete payload rejected", err is not None)

    del_wrong_action = dict(del_payload)
    del_wrong_action["action"] = "publish"
    del_wrong_action["signature"] = client.sign_payload(
        {k: v for k, v in del_wrong_action.items() if k != "signature"}, recipient_priv
    )
    err = relay._validate_delete_payload(del_wrong_action)
    check("wrong action rejected", err is not None and "action" in err)

    # ─── 3. Quota logic (real file-backed DB) ───────────────────────────────
    print("\n[3] check_recipient_quota (real on-disk SQLite)")
    quota_db_path = REPO_ROOT / "_smoke_quota_test.db"
    if quota_db_path.exists():
        quota_db_path.unlink()
    db = relay.init_db(str(quota_db_path))
    lock = threading.Lock()

    ok = gossip.check_recipient_quota(db, lock, recipient_id, max_messages=3, max_bytes=10_000_000)
    check("empty recipient passes quota", ok is True)

    now = datetime.now(timezone.utc).isoformat()
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    for i in range(3):
        db.execute(
            "INSERT INTO messages (recipient_id, sender_pubkey, signature, payload, expires_at, received_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (recipient_id, "x", f"sig-{i}", "x" * 100, future, now),
        )
    db.commit()

    ok = gossip.check_recipient_quota(db, lock, recipient_id, max_messages=3, max_bytes=10_000_000)
    check("recipient at max_messages cap rejected", ok is False)

    ok = gossip.check_recipient_quota(db, lock, recipient_id, max_messages=10, max_bytes=250)
    check("recipient at max_bytes cap rejected", ok is False)

    db.execute("DELETE FROM messages")
    db.commit()
    expired = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    for i in range(5):
        db.execute(
            "INSERT INTO messages (recipient_id, sender_pubkey, signature, payload, expires_at, received_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (recipient_id, "x", f"expired-sig-{i}", "x" * 100, expired, now),
        )
    db.commit()
    ok = gossip.check_recipient_quota(db, lock, recipient_id, max_messages=3, max_bytes=10_000_000)
    check("EXPIRED-but-unswept rows still count against quota (bypass closed)", ok is False)

    db.execute("DELETE FROM messages")
    db.commit()

    # ─── 3b. Atomic quota re-check inside insert_message_and_maybe_gossip ──
    print("\n[3b] insert_message_and_maybe_gossip atomic quota re-check")
    for i in range(2):
        m = build_signed_payload(sender_priv, recipient_pub_b64, f"fill-{i}", ttl_seconds=3600)
        is_new, row_id, quota_exceeded = gossip.insert_message_and_maybe_gossip(
            db, lock, m, recipient_id, now, None, quota_max_messages=2, quota_max_bytes=10_000_000,
        )
        check(f"insert #{i} within cap succeeds", is_new is True and quota_exceeded is False)

    m3 = build_signed_payload(sender_priv, recipient_pub_b64, "overflow", ttl_seconds=3600)
    is_new, row_id, quota_exceeded = gossip.insert_message_and_maybe_gossip(
        db, lock, m3, recipient_id, now, None, quota_max_messages=2, quota_max_bytes=10_000_000,
    )
    check("insert past cap is rejected atomically (quota_exceeded=True)", is_new is False and quota_exceeded is True)
    row = db.execute("SELECT 1 FROM messages WHERE signature=?", (m3["signature"],)).fetchone()
    check("...and the rejected message was NOT actually inserted", row is None)

    m4 = build_signed_payload(sender_priv, recipient_pub_b64, "unlimited", ttl_seconds=3600)
    is_new, row_id, quota_exceeded = gossip.insert_message_and_maybe_gossip(
        db, lock, m4, recipient_id, now, None,
    )
    check("insert with no quota params bypasses quota entirely", is_new is True and quota_exceeded is False)

    db.execute("DELETE FROM messages")
    db.commit()

    # ─── 4. resolve_deletion_request two-phase resolution ───────────────────
    print("\n[4] resolve_deletion_request (two-phase pending/confirmed, day_key)")

    sig_a = "sig-pending-match"
    db.execute(
        "INSERT INTO pending_deletions (target_signature, requester_pubkey, requested_at, day_key) "
        "VALUES (?, ?, ?, ?)",
        (sig_a, recipient_pub_b64, now, base64.b64encode(protocol.inbox_day_key(recipient_secret, today)).decode()),
    )
    db.commit()
    discard = gossip.resolve_deletion_request(db, lock, sig_a, recipient_id, default_max_ttl)
    check("pending request matching TODAY's recipient_id -> discard (True)", discard is True)
    row = db.execute("SELECT confirmed FROM deletion_requests WHERE target_signature=?", (sig_a,)).fetchone()
    check("...and promoted to confirmed=1", row is not None and row[0] == 1)

    sig_a2 = "sig-pending-match-yesterday"
    db.execute(
        "INSERT INTO pending_deletions (target_signature, requester_pubkey, requested_at, day_key) "
        "VALUES (?, ?, ?, ?)",
        (sig_a2, recipient_pub_b64, now, base64.b64encode(protocol.inbox_day_key(recipient_secret, yesterday)).decode()),
    )
    db.commit()
    discard = gossip.resolve_deletion_request(db, lock, sig_a2, id_yesterday, default_max_ttl)
    check("pending request carrying a NON-today day_key -> discard (True)", discard is True)

    sig_b = "sig-pending-mismatch"
    db.execute(
        "INSERT INTO pending_deletions (target_signature, requester_pubkey, requested_at, day_key) "
        "VALUES (?, ?, ?, ?)",
        (sig_b, client.pubkey_to_b64(attacker_priv.public_key()), now, base64.b64encode(protocol.inbox_day_key(client.derive_inbox_secret(attacker_priv), today)).decode()),
    )
    db.commit()
    discard = gossip.resolve_deletion_request(db, lock, sig_b, recipient_id, default_max_ttl)
    check("pending request from a DIFFERENT pubkey (its day_key cannot match) -> proceed (False)", discard is False)
    row = db.execute("SELECT 1 FROM pending_deletions WHERE target_signature=?", (sig_b,)).fetchone()
    check("...and the bogus pending row is cleaned up", row is None)

    sig_c = "sig-already-confirmed"
    db.execute(
        "INSERT INTO deletion_requests (target_signature, requester_pubkey, requester_recipient_id, confirmed, requested_at) "
        "VALUES (?, ?, ?, 1, ?)",
        (sig_c, recipient_pub_b64, recipient_id, now),
    )
    db.commit()
    discard = gossip.resolve_deletion_request(db, lock, sig_c, recipient_id, default_max_ttl)
    check("already-confirmed tombstone -> discard (True)", discard is True)

    discard = gossip.resolve_deletion_request(db, lock, "sig-no-request-at-all", recipient_id, default_max_ttl)
    check("no deletion_requests row -> proceed (False)", discard is False)

    db.execute("DELETE FROM deletion_requests")
    db.execute("DELETE FROM pending_deletions")
    db.commit()

    # ─── 5. handle_delete_request authorization (day-search) ───────────────
    print("\n[5] handle_delete_request (authorization + oracle-resistance, day_key)")

    msg = build_signed_payload(sender_priv, recipient_pub_b64, "secret content", ttl_seconds=3600)
    gossip.insert_message_and_maybe_gossip(db, lock, msg, recipient_id, now, None)

    wrong_delete = build_delete_payload(attacker_priv, msg["signature"])
    resp, did_confirm = gossip.handle_delete_request(db, lock, wrong_delete, default_max_ttl)
    check("attacker delete on someone else's message -> not confirmed", did_confirm is False)
    check("...response indistinguishable from not-found", resp == {"status": "delete_requested"})
    row = db.execute("SELECT 1 FROM messages WHERE signature=?", (msg["signature"],)).fetchone()
    check("...and the message is NOT deleted", row is not None)
    pending_row = db.execute(
        "SELECT 1 FROM deletion_requests WHERE target_signature=? "
        "UNION ALL SELECT 1 FROM pending_deletions WHERE target_signature=?",
        (msg["signature"], msg["signature"])
    ).fetchone()
    check("...and NO deletion row (confirmed or pending) was written for the wrong owner", pending_row is None)

    unknown_delete = build_delete_payload(recipient_priv, "signature-that-does-not-exist-yet")
    resp, did_confirm = gossip.handle_delete_request(db, lock, unknown_delete, default_max_ttl)
    check("delete for not-yet-arrived signature -> pending, not confirmed", did_confirm is False)
    check("...response is delete_requested", resp == {"status": "delete_requested"})
    row = db.execute(
        "SELECT 1 FROM pending_deletions WHERE target_signature=?",
        ("signature-that-does-not-exist-yet",)
    ).fetchone()
    check("...and a PENDING row was recorded", row is not None)

    right_delete = build_delete_payload(recipient_priv, msg["signature"])
    resp, did_confirm = gossip.handle_delete_request(db, lock, right_delete, default_max_ttl)
    check("owner delete -> confirmed", did_confirm is True)
    check("...response is deleted/async", resp == {"status": "deleted", "propagation": "async"})
    row = db.execute("SELECT 1 FROM messages WHERE signature=?", (msg["signature"],)).fetchone()
    check("...and the message row is actually gone", row is None)
    row = db.execute(
        "SELECT confirmed FROM deletion_requests WHERE target_signature=?", (msg["signature"],)
    ).fetchone()
    check("...and a CONFIRMED tombstone exists", row is not None and row[0] == 1)

    resp2, did_confirm2 = gossip.handle_delete_request(db, lock, right_delete, default_max_ttl)
    check("repeat delete on already-deleted message -> idempotent, not confirmed again", did_confirm2 is False)
    row = db.execute(
        "SELECT confirmed FROM deletion_requests WHERE target_signature=?", (msg["signature"],)
    ).fetchone()
    check("...confirmed tombstone still intact (not downgraded)", row is not None and row[0] == 1)

    msg_past = build_signed_payload(sender_priv, recipient_pub_b64, "old message", ttl_seconds=3600, day_offset=2)
    gossip.insert_message_and_maybe_gossip(db, lock, msg_past, msg_past["recipient_id"], now, None)
    today_key_delete = build_delete_payload(recipient_priv, msg_past["signature"])
    resp, did_confirm = gossip.handle_delete_request(db, lock, today_key_delete, default_max_ttl)
    check("owner delete with TODAY's key on a message addressed 2 days ago -> not confirmed", did_confirm is False)
    past_delete = build_delete_payload(recipient_priv, msg_past["signature"], day_offset=2)
    resp, did_confirm = gossip.handle_delete_request(db, lock, past_delete, default_max_ttl)
    check("owner delete with that day's key on a message addressed 2 days ago -> confirmed", did_confirm is True)
    row = db.execute("SELECT 1 FROM messages WHERE signature=?", (msg_past["signature"],)).fetchone()
    check("...and that message row is actually gone", row is None)

    db.close()
    quota_db_path.unlink()

    # ─── 6. Multi-day fetch (IN clause) ─────────────────────────────────────
    print("\n[6] Multi-day fetch-equivalent query")
    fetch_db_path = REPO_ROOT / "_smoke_fetch_test.db"
    if fetch_db_path.exists():
        fetch_db_path.unlink()
    db = relay.init_db(str(fetch_db_path))
    lock = threading.Lock()

    for offset in (0, 1, 3):
        m = build_signed_payload(sender_priv, recipient_pub_b64, f"day-{offset}-message",
                                  ttl_seconds=3600, day_offset=offset)
        gossip.insert_message_and_maybe_gossip(db, lock, m, m["recipient_id"], now, None)

    candidate_ids = list(client._candidate_inbox(recipient_pub_der, recipient_secret, default_max_ttl))
    placeholders = ",".join("?" * len(candidate_ids))
    now_iso = datetime.now(timezone.utc).isoformat()
    rows = db.execute(
        f"SELECT payload FROM messages WHERE recipient_id IN ({placeholders}) AND expires_at > ? ORDER BY id ASC",
        (*candidate_ids, now_iso)
    ).fetchall()
    recovered_texts = set()
    for row in rows:
        payload = json.loads(row[0])
        recovered_texts.add(client.decrypt_message(payload, recipient_priv))
    check("multi-day IN-clause query recovers messages from all 3 different day-buckets",
          recovered_texts == {"day-0-message", "day-1-message", "day-3-message"})

    db.close()
    fetch_db_path.unlink()

    # ─── 7. Database audit: raw-byte forensic check ─────────────────────────
    print("\n[7] Database audit — raw file bytes after secure delete")
    audit_db_path = REPO_ROOT / "_smoke_audit_test.db"
    if audit_db_path.exists():
        audit_db_path.unlink()

    marker = "UNMISTAKABLE_MARKER_STRING_8f3a91"
    db = relay.init_db(str(audit_db_path))

    marker_msg = build_signed_payload(sender_priv, recipient_pub_b64, marker, ttl_seconds=3600)
    db.execute(
        "INSERT INTO messages (recipient_id, sender_pubkey, signature, payload, expires_at, received_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (recipient_id, "sender-x", "audit-sig-1",
         json.dumps({**marker_msg, "_raw_marker": marker}),
         (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), now),
    )
    db.commit()

    raw_bytes_before = audit_db_path.read_bytes()
    check("marker IS present in file before delete (sanity check)", marker.encode() in raw_bytes_before)

    db.execute("DELETE FROM messages WHERE signature = ?", ("audit-sig-1",))
    db.commit()
    db.close()

    raw_bytes_after = audit_db_path.read_bytes()
    check("marker is ABSENT from raw file bytes after secure delete", marker.encode() not in raw_bytes_after)

    audit_db_path.unlink()

    # ─── 8. client.py identity key passphrase round-trip ───────────────────
    print("\n[8] client.py identity key encryption (passphrase round-trip)")

    key_test_home = Path(tempfile.mkdtemp(prefix="aethernode-smoke-keyhome-"))
    orig_home = client._KEY_DIR
    orig_priv = client.PRIV_KEY_FILE
    orig_pub = client.PUB_KEY_FILE
    try:
        client._KEY_DIR = key_test_home
        client.PRIV_KEY_FILE = key_test_home / "identity.pem"
        client.PUB_KEY_FILE = key_test_home / "identity.pub"

        os.environ["_SMOKE_TEST_PASSPHRASE"] = "correct-horse-battery-staple"
        priv1 = client.load_or_generate_identity("_SMOKE_TEST_PASSPHRASE")
        check("generated key with a passphrase", client.PRIV_KEY_FILE.exists())

        priv2 = client.load_or_generate_identity("_SMOKE_TEST_PASSPHRASE")
        check("reload with correct passphrase succeeds and matches",
              priv1.private_numbers() == priv2.private_numbers())

        os.environ["_SMOKE_TEST_PASSPHRASE"] = "wrong-passphrase"
        wrong_pw_rejected = False
        try:
            client.load_or_generate_identity("_SMOKE_TEST_PASSPHRASE")
        except SystemExit:
            wrong_pw_rejected = True
        check("reload with wrong passphrase fails cleanly (not silently accepted)", wrong_pw_rejected)
    finally:
        client._KEY_DIR = orig_home
        client.PRIV_KEY_FILE = orig_priv
        client.PUB_KEY_FILE = orig_pub
        os.environ.pop("_SMOKE_TEST_PASSPHRASE", None)
        shutil.rmtree(key_test_home, ignore_errors=True)

    key_test_home2 = Path(tempfile.mkdtemp(prefix="aethernode-smoke-keyhome-"))
    try:
        client._KEY_DIR = key_test_home2
        client.PRIV_KEY_FILE = key_test_home2 / "identity.pem"
        client.PUB_KEY_FILE = key_test_home2 / "identity.pub"

        priv3 = client.load_or_generate_identity(None)  # no --key-passphrase-env at all
        priv4 = client.load_or_generate_identity(None)
        check("unencrypted key (no passphrase requested) still round-trips — backward compatible default",
              priv3.private_numbers() == priv4.private_numbers())
    finally:
        client._KEY_DIR = orig_home
        client.PRIV_KEY_FILE = orig_priv
        client.PUB_KEY_FILE = orig_pub
        shutil.rmtree(key_test_home2, ignore_errors=True)

    # ─── 9. gossip.py relay identity key passphrase round-trip ─────────────
    print("\n[9] gossip.py relay identity key encryption (passphrase round-trip)")

    relay_id_dir = Path(tempfile.mkdtemp(prefix="aethernode-smoke-relayid-")) / "identity"
    try:
        os.environ["_SMOKE_RELAY_PASSPHRASE"] = "another-correct-horse"
        key_path1, cert_path1, pw1 = gossip.load_or_generate_relay_identity(relay_id_dir, "_SMOKE_RELAY_PASSPHRASE")
        check("generated relay key with a passphrase", key_path1.exists() and pw1 == b"another-correct-horse")

        key_path2, cert_path2, pw2 = gossip.load_or_generate_relay_identity(relay_id_dir, "_SMOKE_RELAY_PASSPHRASE")
        check("reload with correct relay passphrase resolves the same password", pw2 == pw1)

        # Confirm the on-disk key is genuinely encrypted (unencrypted
        # loading must fail), and that build_server_ssl_context's
        # load_cert_chain path actually accepts the resolved password.
        from cryptography.hazmat.primitives import serialization as _ser
        unencrypted_load_failed = False
        try:
            _ser.load_pem_private_key(key_path1.read_bytes(), password=None)
        except TypeError:
            unencrypted_load_failed = True
        check("relay key on disk is genuinely encrypted (password=None load fails)", unencrypted_load_failed)

        dummy_trust_store = gossip.TrustStore(Path("__nonexistent_peers.json__"), Path("__nonexistent_blacklist.json__"))
        ssl_ctx = gossip.build_server_ssl_context(cert_path1, key_path1, dummy_trust_store, pw1)
        check("build_server_ssl_context accepts the resolved relay key password", ssl_ctx is not None)
    finally:
        os.environ.pop("_SMOKE_RELAY_PASSPHRASE", None)
        shutil.rmtree(relay_id_dir.parent, ignore_errors=True)

    # ─── 10. Deletion anti-entropy: _apply_confirmed_deletion + /gossip/deletions query ──
    print("\n[10] Deletion anti-entropy reconciliation (_apply_confirmed_deletion, cursor query)")

    sync_db_path = REPO_ROOT / "_smoke_deletion_sync_test.db"
    if sync_db_path.exists():
        sync_db_path.unlink()
    db = relay.init_db(str(sync_db_path))
    lock = threading.Lock()

    msg = build_signed_payload(sender_priv, recipient_pub_b64, "reconcile me", ttl_seconds=3600)
    gossip.insert_message_and_maybe_gossip(db, lock, msg, recipient_id, now, None)
    row = db.execute("SELECT 1 FROM messages WHERE signature=?", (msg["signature"],)).fetchone()
    check("setup: message present before reconciliation", row is not None)

    # Simulate what AntiEntropySync._sync_deletions_with_peer does after
    # pulling ONE confirmed row from a peer, without needing a real socket:
    # call the exact same shared helper it calls.
    with lock:
        gossip._apply_confirmed_deletion(
            db, msg["signature"], "peer-supplied-requester-pubkey", "peer-supplied-recipient-id", now,
        )
        db.commit()
    row = db.execute("SELECT 1 FROM messages WHERE signature=?", (msg["signature"],)).fetchone()
    check("reconciled deletion removes the message this relay held", row is None)
    row = db.execute(
        "SELECT confirmed FROM deletion_requests WHERE target_signature=?", (msg["signature"],)
    ).fetchone()
    check("...and writes a confirmed tombstone locally", row is not None and row[0] == 1)

    # Reconciling a deletion for a message this relay never had must still
    # record the tombstone (so a later arrival is caught, and so it's
    # available for THIS relay's own peers to pull in turn).
    with lock:
        gossip._apply_confirmed_deletion(
            db, "signature-never-seen-here", "peer-pubkey", "peer-recipient-id", now,
        )
        db.commit()
    row = db.execute(
        "SELECT confirmed FROM deletion_requests WHERE target_signature=?", ("signature-never-seen-here",)
    ).fetchone()
    check("reconciling a deletion for an absent message still records the tombstone",
          row is not None and row[0] == 1)

    # The exact query /gossip/deletions runs: confirms the id-cursor
    # pagination and the confirmed-only filter both behave correctly.
    rows = db.execute(
        "SELECT id, target_signature, requester_pubkey, requester_recipient_id, requested_at "
        "FROM deletion_requests WHERE id > ? AND confirmed = 1 ORDER BY id ASC LIMIT ?",
        (0, gossip.GOSSIP_PULL_BATCH_LIMIT),
    ).fetchall()
    check("/gossip/deletions query returns both confirmed tombstones", len(rows) == 2)

    db.execute(
        "INSERT INTO pending_deletions (target_signature, requester_pubkey, requested_at, day_key) "
        "VALUES (?, ?, ?, ?)",
        ("still-pending-signature", "x", now, ""),
    )
    db.commit()
    rows_after_pending = db.execute(
        "SELECT id FROM deletion_requests WHERE id > ? AND confirmed = 1 ORDER BY id ASC LIMIT ?",
        (0, gossip.GOSSIP_PULL_BATCH_LIMIT),
    ).fetchall()
    check("/gossip/deletions query never returns a PENDING (unconfirmed) row",
          len(rows_after_pending) == 2)

    # Regression test for a bug the adversarial review caught: resolving a
    # PENDING request to confirmed must assign it a FRESH id (via
    # _apply_confirmed_deletion), not silently keep its original one via a
    # plain UPDATE. A peer's anti-entropy cursor only advances based on ids
    # it has actually seen in a confirmed=1 response; if a later-confirmed
    # row kept an id lower than one the peer's cursor already passed (by
    # seeing OTHER, higher-id rows get confirmed and synced first), that
    # peer would never see it again.
    late_pending_sig = "late-pending-signature"
    db.execute(
        "INSERT INTO pending_deletions (target_signature, requester_pubkey, requested_at, day_key) "
        "VALUES (?, ?, ?, ?)",
        (late_pending_sig, recipient_pub_b64, now, base64.b64encode(protocol.inbox_day_key(recipient_secret, today)).decode()),
    )
    db.commit()
    pending_id_before = db.execute(
        "SELECT id FROM pending_deletions WHERE target_signature = ?", (late_pending_sig,)
    ).fetchone()[0]

    # Simulate OTHER, later-arriving confirmed deletions overtaking this
    # still-pending row's id — exactly the ordering that triggered the bug:
    # a peer's cursor advances past these higher ids on its next sync,
    # before this pending row is ever resolved.
    for i in range(3):
        db.execute(
            "INSERT INTO deletion_requests (target_signature, requester_pubkey, requester_recipient_id, confirmed, requested_at) "
            "VALUES (?, ?, ?, 1, ?)",
            (f"later-confirmed-sig-{i}", "x", "y", now),
        )
    db.commit()
    simulated_peer_cursor = db.execute("SELECT MAX(id) FROM deletion_requests WHERE confirmed = 1").fetchone()[0]
    check("setup: the pending row's original id is already behind a peer's simulated cursor",
          pending_id_before <= simulated_peer_cursor)

    discard = gossip.resolve_deletion_request(db, lock, late_pending_sig, recipient_id, default_max_ttl)
    check("resolve_deletion_request confirms a matching pending request", discard is True)

    resolved_id = db.execute(
        "SELECT id, confirmed FROM deletion_requests WHERE target_signature = ?", (late_pending_sig,)
    ).fetchone()
    check("...and the confirmed row's id is now FRESH — past the peer's already-advanced cursor "
          "(not stuck at its stale original id)",
          resolved_id is not None and resolved_id[1] == 1 and resolved_id[0] > simulated_peer_cursor)

    db.close()
    sync_db_path.unlink()

    # ─── 11. Signature base64 malleability ──────────────────────────────────
    # 'signature' is excluded from the signed canonical form, while dedup
    # (UNIQUE, message_exists) and tombstones compare the exact string. Any
    # second spelling that decodes to the same bytes would therefore be a
    # "new" message to the relay: a deleted message could be resurrected
    # mesh-wide and one message could fill a recipient's quota.
    print("\n[11] Signature base64 malleability (one spelling per signature)")

    def signature_variants(sig):
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        variants = {
            "trailing newline": sig + "\n",
            "leading '!'": "!" + sig,
            "space in the middle": sig[:100] + " " + sig[100:],
            "extra '=' padding": sig + "=",
            "padding stripped": sig.rstrip("="),
        }
        if sig.endswith("==") and not sig.endswith("==="):
            # The last data char before '==' carries 4 unused padding bits:
            # flipping one yields a different string with identical bytes.
            last = sig[-3]
            flipped = alphabet[alphabet.index(last) ^ 1]
            variants["non-zero padding bits"] = sig[:-3] + flipped + "=="
        urlsafe = sig.replace("+", "-").replace("/", "_")
        if urlsafe != sig:
            variants["urlsafe alphabet"] = urlsafe
        return variants

    pub_msg = build_signed_payload(sender_priv, recipient_pub_b64, "malleability target", ttl_seconds=3600)
    pub_variants = signature_variants(pub_msg["signature"])
    check("RSA-2048 signature ends with '==' so the padding-bits variant is exercised",
          "non-zero padding bits" in pub_variants)
    if "non-zero padding bits" in pub_variants:
        check("...and that variant decodes (non-strict) to the very same bytes",
              base64.b64decode(pub_variants["non-zero padding bits"]) == base64.b64decode(pub_msg["signature"]))

    check("canonical signature still accepted by _validate_publish_payload",
          relay._validate_publish_payload(pub_msg) is None)
    check("canonical signature still accepted by client.verify_payload_signature",
          client.verify_payload_signature(pub_msg) is True)

    for label, variant in pub_variants.items():
        forged = {**pub_msg, "signature": variant}
        check(f"publish with {label} signature rejected with the exact error",
              relay._validate_publish_payload(forged) == "Signature verification failed — message rejected")
        check(f"client rejects {label} signature",
              client.verify_payload_signature(forged) is False)

    for label, bad in {"empty": "", "None": None, "int": 123, "list": [pub_msg["signature"]]}.items():
        forged = {**pub_msg, "signature": bad}
        try:
            err = relay._validate_publish_payload(forged)
            client_ok = client.verify_payload_signature(forged)
            raised = False
        except Exception:
            raised = True
        check(f"{label} signature refused cleanly (no exception)",
              not raised and err == "Signature verification failed — message rejected" and client_ok is False)

    del_payload_ok = build_delete_payload(recipient_priv, pub_msg["signature"])
    check("canonical delete signature still accepted", relay._validate_delete_payload(del_payload_ok) is None)
    for label, variant in signature_variants(del_payload_ok["signature"]).items():
        forged = {**del_payload_ok, "signature": variant}
        check(f"delete with {label} signature rejected with the exact error",
              relay._validate_delete_payload(forged) == "Signature verification failed — delete request rejected")

    # Real effect: a confirmed deletion must not be undone by re-spelling the
    # signature. Mirrors relay._do_publish's order of gates.
    mall_db_path = REPO_ROOT / "_smoke_malleability_test.db"
    if mall_db_path.exists():
        mall_db_path.unlink()
    db = relay.init_db(str(mall_db_path))
    lock = threading.Lock()
    now = datetime.now(timezone.utc).isoformat()

    def publish_like_relay(payload):
        sig = payload.get("signature")
        if isinstance(sig, str) and gossip.message_exists(db, lock, sig):
            return "duplicate"
        if relay._validate_publish_payload(payload) is not None:
            return "rejected"
        if gossip.resolve_deletion_request(db, lock, payload["signature"], payload["recipient_id"], default_max_ttl):
            return "discarded"
        is_new, _, _ = gossip.insert_message_and_maybe_gossip(db, lock, payload, payload["recipient_id"], now, None)
        return "inserted" if is_new else "duplicate"

    check("original message is published", publish_like_relay(pub_msg) == "inserted")
    _, did_confirm = gossip.handle_delete_request(db, lock, del_payload_ok, default_max_ttl)
    check("owner deletion is confirmed", did_confirm is True)
    check("republishing the canonical signature is discarded by the tombstone",
          publish_like_relay(pub_msg) == "discarded")
    for label, variant in pub_variants.items():
        outcome = publish_like_relay({**pub_msg, "signature": variant})
        check(f"deleted message NOT resurrected via {label} signature (got {outcome})",
              outcome in ("rejected", "discarded", "duplicate"))
    remaining = db.execute("SELECT COUNT(*) FROM messages WHERE recipient_id = ?",
                           (pub_msg["recipient_id"],)).fetchone()[0]
    check("no row left for the recipient after the deletion", remaining == 0)

    fresh = build_signed_payload(sender_priv, recipient_pub_b64, "a genuinely new message", ttl_seconds=3600)
    check("a genuinely new canonical message is still accepted", publish_like_relay(fresh) == "inserted")

    db.close()
    mall_db_path.unlink()

    # ─── 12. Negative Content-Length must not bypass the body cap ──────────
    # int("-1") passes the "> max" guard, and rfile.read(-1) then reads until
    # EOF with no bound at all: an unauthenticated client could stream an
    # unlimited body into memory on every listener.
    print("\n[12] Negative Content-Length (body-size cap bypass)")
    import io
    import socket
    import types

    oversized = b"x" * (relay._MAX_BODY_BYTES + 4096)
    for handler_cls in (relay.RelayHandler, gossip.GossipHandler):
        name = handler_cls.__name__
        for length in (-1, -999_999, 0):
            fake = types.SimpleNamespace(rfile=io.BytesIO(oversized))
            got = handler_cls._read_body(fake, length)
            check(f"{name}._read_body({length}) returns None and reads nothing",
                  got is None and fake.rfile.tell() == 0)
        fake = types.SimpleNamespace(rfile=io.BytesIO(b'{"a":1}trailing'))
        check(f"{name}._read_body(7) still reads exactly the declared body",
              handler_cls._read_body(fake, 7) == b'{"a":1}' and fake.rfile.tell() == 7)

    def raw_exchange(handler_cls, server_attrs, path, content_length, body):
        """Drive the real handler over a local socketpair and return (status, json)."""
        client_sock, server_sock = socket.socketpair()
        client_sock.settimeout(10)
        server_sock.settimeout(10)
        head = (f"POST {path} HTTP/1.1\r\nHost: relay\r\n"
                f"Content-Type: application/json\r\nContent-Length: {content_length}\r\n"
                f"Connection: close\r\n\r\n").encode()

        def write_request():
            # In its own thread: socketpair buffers are small on macOS, so a
            # body larger than the buffer blocks until the handler reads it
            # (or until the server end closes, when the fixed handler never
            # reads it at all).
            try:
                client_sock.sendall(head + body)
                client_sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        writer = threading.Thread(target=write_request, daemon=True)
        writer.start()
        try:
            handler_cls(server_sock, ("", 0), types.SimpleNamespace(**server_attrs))
            # Read the full response BEFORE closing the server end: closing a
            # socket with unread request bytes makes Windows send a reset that
            # would discard the response (a test artifact, not relay behavior).
            raw = b""
            while b"\r\n\r\n" not in raw:
                chunk = client_sock.recv(65536)
                if not chunk:
                    raise ConnectionError("handler closed without a response")
                raw += chunk
            head_part, body_part = raw.split(b"\r\n\r\n", 1)
            declared = int([ln.split(b":", 1)[1] for ln in head_part.split(b"\r\n")
                            if ln.lower().startswith(b"content-length:")][0])
            while len(body_part) < declared:
                chunk = client_sock.recv(65536)
                if not chunk:
                    break
                body_part += chunk
            status = int(head_part.split(b" ", 2)[1])
            return status, json.loads(body_part[:declared])
        finally:
            server_sock.close()
            writer.join(timeout=10)
            client_sock.close()

    relay_attrs = {"db": None, "gossip_ctx": None, "client_publish_limiter": None,
                   "recipient_quota_max_messages": 1, "recipient_quota_max_bytes": 1}
    gossip_attrs = {"max_body_bytes": relay._MAX_BODY_BYTES}
    endpoints = [(relay.RelayHandler, relay_attrs, "/publish"),
                 (relay.RelayHandler, relay_attrs, "/fetch"),
                 (relay.RelayHandler, relay_attrs, "/delete"),
                 (gossip.GossipHandler, gossip_attrs, "/gossip/publish"),
                 (gossip.GossipHandler, gossip_attrs, "/gossip/delete")]
    for handler_cls, attrs, path in endpoints:
        for length in ("-1", "-999999", "abc"):
            try:
                status, body = raw_exchange(handler_cls, attrs, path, length, oversized)
            except Exception as exc:
                status, body = None, {"error": f"exception: {exc!r}"}
            check(f"{path} with Content-Length {length} -> 400 'Empty request body' (got {status} {body.get('error')})",
                  status == 400 and body == {"error": "Empty request body"})

    # ─── 13. expires_at stored in one canonical form ────────────────────────
    # fromisoformat accepts basic ("20270102T120000Z"), ISO-week and
    # space-separated spellings. The raw string used to be stored and then
    # compared as TEXT against an extended-format "now", so a basic or week
    # spelling sorted after every "now" of the same year: the message was
    # served and never purged for up to a year instead of max_ttl.
    print("\n[13] expires_at normalization (retention bound)")

    exp = (datetime.now(timezone.utc) + timedelta(days=2)).replace(microsecond=0)
    spellings = {
        "basic": exp.strftime("%Y%m%dT%H%M%SZ"),
        "ISO week": exp.strftime("%G-W%V-%uT%H:%M:%SZ"),
        "space separator": exp.strftime("%Y-%m-%d %H:%M:%S+00:00"),
        "Z suffix": exp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "+00:00 offset": exp.isoformat(),
        "with microseconds": exp.replace(microsecond=250000).isoformat(),
    }
    canonical_exp = exp.isoformat(timespec="microseconds")

    class _FrozenDatetime(datetime):
        frozen = None

        @classmethod
        def now(cls, tz=None):
            return cls.frozen

    exp_db_path = REPO_ROOT / "_smoke_expires_test.db"
    for label, spelled in spellings.items():
        if exp_db_path.exists():
            exp_db_path.unlink()
        db = relay.init_db(str(exp_db_path))
        lock = threading.Lock()
        msg = build_signed_payload(sender_priv, recipient_pub_b64, f"expiry {label}")
        msg["expires_at"] = spelled
        msg["signature"] = client.sign_payload({k: v for k, v in msg.items() if k != "signature"}, sender_priv)
        check(f"{label}: relay accepts the spelling as a valid expiry", relay._validate_publish_payload(msg) is None)
        gossip.insert_message_and_maybe_gossip(db, lock, msg, msg["recipient_id"], now, None)

        stored = db.execute("SELECT expires_at FROM messages WHERE signature = ?", (msg["signature"],)).fetchone()
        expected = datetime.fromisoformat(spelled).astimezone(timezone.utc).isoformat(timespec="microseconds")
        check(f"{label}: stored expires_at is canonical ({stored[0] if stored else None})",
              stored is not None and stored[0] == expected)
        check(f"{label}: the signed payload itself is untouched",
              json.loads(db.execute("SELECT payload FROM messages").fetchone()[0])["expires_at"] == spelled)

        real_exp = datetime.fromisoformat(spelled).astimezone(timezone.utc)
        before = (real_exp - timedelta(seconds=1)).isoformat()
        after = (real_exp + timedelta(seconds=1)).isoformat()
        fetch_sql = "SELECT 1 FROM messages WHERE recipient_id IN (?) AND expires_at > ?"
        check(f"{label}: /fetch query still serves it one second before expiry",
              db.execute(fetch_sql, (msg["recipient_id"], before)).fetchone() is not None)
        check(f"{label}: /fetch query no longer serves it one second after expiry",
              db.execute(fetch_sql, (msg["recipient_id"], after)).fetchone() is None)

        sweeper = relay._CleanupJob(db=db, db_lock=lock, max_ttl_seconds=default_max_ttl, interval_s=3600)
        original_datetime = relay.datetime
        try:
            relay.datetime = _FrozenDatetime
            _FrozenDatetime.frozen = real_exp - timedelta(seconds=1)
            sweeper._run_once()
            kept = db.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
            _FrozenDatetime.frozen = real_exp + timedelta(seconds=1)
            sweeper._run_once()
            left = db.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        finally:
            relay.datetime = original_datetime
        check(f"{label}: cleanup sweep keeps it before expiry and purges it after",
              kept == 1 and left == 0)
        db.close()
    exp_db_path.unlink()
    check("canonical form used for comparison is extended ISO with microseconds",
          canonical_exp.endswith(".000000+00:00"))

    # ─── 14. Client facing a malicious relay ────────────────────────────────
    # Everything a relay returns is attacker-controlled from the client's
    # point of view: /health's max_ttl_seconds drove an unbounded HMAC loop,
    # responses were read with no size limit, and malformed 'messages'
    # entries crashed cmd_fetch with a traceback.
    print("\n[14] Client vs malicious relay (bounded work, no crash)")
    import contextlib
    import io
    import time

    fake_onion = "http://" + "a" * 56 + ".onion"

    class _FakeResp:
        def __init__(self, data):
            self.data = data
            self.read_sizes = []

        def read(self, n=-1):
            self.read_sizes.append(n)
            return self.data if n is None or n < 0 else self.data[:n]

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class _FakeOpener:
        def __init__(self, resp):
            self.resp = resp

        def open(self, req, timeout=None):
            return self.resp

    original_get_opener = client._get_opener
    original_limit = getattr(client, "_MAX_RESPONSE_BYTES", None)
    try:
        client._MAX_RESPONSE_BYTES = 1000
        cases = {
            "oversized body": (b'{"a":"' + b"x" * 5000 + b'"}', "Relay response exceeds 1000 bytes"),
            "invalid JSON": (b"not json", "Relay returned invalid JSON"),
            "JSON array instead of object": (b"[1,2]", "Relay returned a JSON value that is not an object"),
        }
        for label, (data, expected) in cases.items():
            for fn_name, call in (("_http_get", lambda: client._http_get(fake_onion + "/health")),
                                  ("_http_post", lambda: client._http_post(fake_onion + "/fetch", {"ids": []}))):
                resp = _FakeResp(data)
                client._get_opener = lambda resp=resp: _FakeOpener(resp)
                try:
                    call()
                    outcome = "no error"
                except ConnectionError as exc:
                    outcome = str(exc)
                except Exception as exc:
                    outcome = f"unhandled {type(exc).__name__}"
                check(f"{fn_name} with {label} -> ConnectionError '{expected}' (got {outcome!r})",
                      outcome == expected)
                if label == "oversized body":
                    check(f"{fn_name} never asks for an unbounded read (sizes {resp.read_sizes})",
                          resp.read_sizes and all(isinstance(n, int) and 0 <= n <= 1001 for n in resp.read_sizes))
        resp = _FakeResp(b'{"status":"ok"}')
        client._get_opener = lambda: _FakeOpener(resp)
        check("_http_get nominal JSON object still returned", client._http_get(fake_onion + "/health") == {"status": "ok"})
    finally:
        client._get_opener = original_get_opener
        if original_limit is None:
            if hasattr(client, "_MAX_RESPONSE_BYTES"):
                del client._MAX_RESPONSE_BYTES
        else:
            client._MAX_RESPONSE_BYTES = original_limit

    def run_fetch(health, fetch_result):
        """Run the real cmd_fetch against a fake relay; return (exit_code, stdout, error, seconds, posted)."""
        posted = []
        original_get, original_post = client._http_get, client._http_post
        client._http_get = lambda url: health
        client._http_post = lambda url, body: (posted.append(body), fetch_result)[1]
        out = io.StringIO()
        code, error = 0, None
        started = time.monotonic()
        try:
            with contextlib.redirect_stdout(out):
                client.cmd_fetch(recipient_priv, fake_onion)
        except SystemExit as exc:
            code = exc.code
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        finally:
            client._http_get, client._http_post = original_get, original_post
        return code, out.getvalue(), error, time.monotonic() - started, posted

    good_msg = build_signed_payload(sender_priv, recipient_pub_b64, "hello from a real sender")

    code, out, error, secs, posted = run_fetch({"max_ttl_seconds": default_max_ttl}, {"messages": [good_msg]})
    check("nominal fetch still decrypts a real message",
          error is None and code == 0 and "hello from a real sender" in out)

    code, out, error, secs, posted = run_fetch({"max_ttl_seconds": 10 ** 15}, {"messages": []})
    ids_sent = len(posted[0]["ids"]) if posted else None
    check(f"huge max_ttl_seconds is clamped: bounded time ({secs:.2f}s), 367 ids sent (got {ids_sent}), no crash",
          error is None and secs < 5 and ids_sent == 367)

    for label, bad in {"string": "30", "bool": True, "negative": -5, "zero": 0, "float": 1.5, "null": None}.items():
        code, out, error, secs, posted = run_fetch({"max_ttl_seconds": bad}, {"messages": []})
        check(f"max_ttl_seconds {label} -> exit 1 with a clear error, no traceback ({error or code})",
              error is None and code == 1 and "Relay reported an invalid max_ttl_seconds" in out and not posted)

    code, out, error, secs, posted = run_fetch({}, {"messages": []})
    check("missing max_ttl_seconds still falls back to the default window",
          error is None and code == 0 and posted and len(posted[0]["ids"]) == 32)

    for label, bad in {"string": "abc", "object": {"x": 1}, "null": None, "int": 7}.items():
        code, out, error, secs, posted = run_fetch({"max_ttl_seconds": default_max_ttl}, {"messages": bad})
        check(f"'messages' as {label} -> exit 1 with a clear error, no traceback ({error or code})",
              error is None and code == 1 and "Relay returned a malformed 'messages' field" in out)

    malformed_items = [42, "text", None, ["list"], {"sender_pubkey": 123, "timestamp": 5, "signature": 9}]
    code, out, error, secs, posted = run_fetch({"max_ttl_seconds": default_max_ttl},
                                               {"messages": malformed_items + [good_msg]})
    check(f"malformed message entries are skipped without crashing ({error or code})",
          error is None and code == 0 and out.count("Malformed message skipped") == len(malformed_items))
    check("...and the valid message after them is still decrypted", "hello from a real sender" in out)

    def run_delete(health):
        """Run the real cmd_delete against a fake relay; return (exit_code, stdout, error, seconds, posted)."""
        posted = []
        original_get, original_post = client._http_get, client._http_post
        client._http_get = lambda url: health
        client._http_post = lambda url, body: (posted.append(body), {"messages": []})[1]
        out = io.StringIO()
        code, error = 0, None
        started = time.monotonic()
        try:
            with contextlib.redirect_stdout(out):
                client.cmd_delete(recipient_priv, fake_onion, "sig" * 10)
        except SystemExit as exc:
            code = exc.code
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        finally:
            client._http_get, client._http_post = original_get, original_post
        return code, out.getvalue(), error, time.monotonic() - started, posted

    code, out, error, secs, posted = run_delete({"max_ttl_seconds": 10 ** 15})
    ids_sent = len(posted[0]["ids"]) if posted else None
    check(f"delete: huge max_ttl_seconds is clamped like fetch: bounded time ({secs:.2f}s), "
          f"at most 367 ids sent (got {ids_sent}), no crash ({error})",
          error is None and secs < 5 and ids_sent is not None and ids_sent <= 367)

    for label, bad in {"string": "30", "bool": True, "negative": -5, "null": None}.items():
        code, out, error, secs, posted = run_delete({"max_ttl_seconds": bad})
        check(f"delete: max_ttl_seconds {label} -> exit 1 with a clear error, no traceback ({error or code})",
              error is None and code == 1 and "Relay reported an invalid max_ttl_seconds" in out and not posted)

    # ─── 15. Terminal escape injection in client output ─────────────────────
    # Any sender controls the decrypted text and 'timestamp'; any relay
    # controls error details and statuses. Printed raw, ANSI/C1 controls,
    # carriage returns or bidi overrides could erase or forge client lines
    # such as the green "Signature verified".
    print("\n[15] Terminal escape injection (client output)")
    import contextlib
    import io

    fake_onion = "http://" + "a" * 56 + ".onion"
    own_codes = (client.GREEN, client.RED, client.YELLOW, client.CYAN, client.BOLD, client.DIM, client.RESET)

    def strip_own_codes(text):
        for code in own_codes:
            text = text.replace(code, "")
        return text

    forbidden = {"ESC": "\x1b", "CR": "\r", "C1 CSI": "\x9b", "BEL": "\x07", "RLO": "‮", "LRI": "⁦"}

    def capture(fn, *args, http_get=None, http_post=None):
        original_get, original_post = client._http_get, client._http_post
        if http_get:
            client._http_get = http_get
        if http_post:
            client._http_post = http_post
        out = io.StringIO()
        error = None
        try:
            with contextlib.redirect_stdout(out):
                fn(*args)
        except SystemExit:
            pass
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        finally:
            client._http_get, client._http_post = original_get, original_post
        return strip_own_codes(out.getvalue()), error

    fake_status = "  ✓ Signature verified — message is authentic and unmodified"
    hostile_text = ("hi\x1b[2K\x1b[1A\rcover\x9b31m\x07 ‮evil‬ ⁦x⁩\n" + fake_status)
    hostile = build_signed_payload(sender_priv, recipient_pub_b64, hostile_text)
    hostile["timestamp"] = "2026-01-01\x1b]0;pwned\x07\r\x1b[2K"
    hostile["signature"] = client.sign_payload({k: v for k, v in hostile.items() if k != "signature"}, sender_priv)
    friendly = build_signed_payload(sender_priv, recipient_pub_b64, "line one\nligne deux é 😀\ttab")

    out, error = capture(client.cmd_fetch, recipient_priv, fake_onion,
                         http_get=lambda url: {"max_ttl_seconds": default_max_ttl},
                         http_post=lambda url, body: {"messages": [hostile, friendly]})
    check(f"fetch with hostile content runs without error ({error})", error is None)
    for name, char in forbidden.items():
        check(f"fetch output contains no raw {name} from the network", char not in out)
    genuine = [ln for ln in out.splitlines() if "Signature verified" in ln]
    check("the injected fake status line stays visibly inside the message content",
          any(ln.startswith("  │ ") for ln in genuine)
          and sum(1 for ln in genuine if ln.startswith("  ✓ Signature verified")) == 2)
    check("escaped controls stay visible as text (\\x1b shown literally)", "\\x1b" in out and "\\u202e" in out)
    check("normal multi-line text, accents, emoji and tabs are still readable",
          "line one" in out and "ligne deux é 😀\ttab" in out)

    def failing_post(url, body):
        raise ConnectionError("HTTP 400: \x1b[2J\x1b[Hfake prompt\r‮")

    health_get = lambda url: {"max_ttl_seconds": default_max_ttl}  # noqa: E731
    out, error = capture(client.cmd_delete, recipient_priv, fake_onion, "sig" * 10,
                         http_get=health_get, http_post=failing_post)
    check(f"delete error from the relay is printed without raw controls ({error})",
          error is None and all(c not in out for c in forbidden.values()) and "fake prompt" in out)

    out, error = capture(client.cmd_delete, recipient_priv, fake_onion, friendly["signature"],
                         http_get=health_get,
                         http_post=lambda url, body: ({"messages": [friendly]} if url.endswith("/fetch")
                                                      else {"status": "\x1b[32mdeleted\r"}))
    check(f"unexpected relay status is printed without raw controls ({error})",
          error is None and all(c not in out for c in forbidden.values()))

    # ─── 16. Private key never readable by others, even briefly ─────────────
    # Keys were written with Path.write_bytes (mode from the umask, often
    # 0644) and only chmod-ed to 0600 afterwards, leaving a window where
    # other local users could read the private key. Path.chmod is disabled
    # here to observe the mode the file is actually CREATED with.
    print("\n[16] Private key file permissions at creation")
    import stat as stat_mod

    if os.name != "posix":
        print("  SKIP  POSIX file modes do not exist on this platform (covered by Linux/macOS CI)")
    else:
        original_chmod = Path.chmod
        old_umask = os.umask(0)
        perm_home = Path(tempfile.mkdtemp(prefix="aethernode-smoke-perms-"))
        orig_home, orig_priv, orig_pub = client._KEY_DIR, client.PRIV_KEY_FILE, client.PUB_KEY_FILE
        try:
            Path.chmod = lambda self, mode, **kw: None
            client._KEY_DIR = perm_home
            client.PRIV_KEY_FILE = perm_home / "identity.pem"
            client.PUB_KEY_FILE = perm_home / "identity.pub"

            def mode_of(p):
                return stat_mod.S_IMODE(os.stat(p).st_mode)

            client._generate_keypair(None)
            check(f"client key created 0600 under umask 0 (got {oct(mode_of(client.PRIV_KEY_FILE))})",
                  mode_of(client.PRIV_KEY_FILE) == 0o600)
            check("...and it still loads", client.load_or_generate_identity(None) is not None)

            client.PRIV_KEY_FILE.unlink()
            client.PRIV_KEY_FILE.write_bytes(b"old world-readable key")
            os.chmod(client.PRIV_KEY_FILE, 0o644)
            os.environ["_SMOKE_PERM_PASS"] = "perm-test-passphrase"
            client._generate_keypair("_SMOKE_PERM_PASS")
            check(f"overwriting an existing 0644 key file leaves it 0600 (got {oct(mode_of(client.PRIV_KEY_FILE))})",
                  mode_of(client.PRIV_KEY_FILE) == 0o600)
            check("...and the encrypted key still loads with its passphrase",
                  client.load_or_generate_identity("_SMOKE_PERM_PASS") is not None)

            relay_dir = perm_home / "relay-identity"
            relay_dir.mkdir()
            gossip.generate_relay_identity(relay_dir, None)
            relay_key = relay_dir / gossip.RELAY_KEY_FILE
            check(f"relay identity key created 0600 under umask 0 (got {oct(mode_of(relay_key))})",
                  mode_of(relay_key) == 0o600)
        finally:
            Path.chmod = original_chmod
            os.umask(old_umask)
            client._KEY_DIR, client.PRIV_KEY_FILE, client.PUB_KEY_FILE = orig_home, orig_priv, orig_pub
            os.environ.pop("_SMOKE_PERM_PASS", None)
            shutil.rmtree(perm_home, ignore_errors=True)

    # ─── 17. Pending deletions cannot be squatted ───────────────────────────
    # A delete can outrun its message, so it is recorded as pending. With one
    # pending slot per signature, whoever filed first (anyone who saw the
    # signature) silently blocked the real recipient's request, and the
    # message was later inserted anyway.
    print("\n[17] Pending deletion squatting")

    squat_db_path = REPO_ROOT / "_smoke_squat_test.db"

    def fresh_db():
        if squat_db_path.exists():
            squat_db_path.unlink()
        return relay.init_db(str(squat_db_path))

    def table_exists(db, name):
        return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None

    def pending_count(db, sig):
        n = db.execute("SELECT COUNT(*) FROM deletion_requests WHERE target_signature=? AND confirmed=0",
                       (sig,)).fetchone()[0]
        if table_exists(db, "pending_deletions"):
            n += db.execute("SELECT COUNT(*) FROM pending_deletions WHERE target_signature=?", (sig,)).fetchone()[0]
        return n

    def confirmed_requester(db, sig):
        row = db.execute("SELECT requester_pubkey FROM deletion_requests WHERE target_signature=? AND confirmed=1",
                         (sig,)).fetchone()
        return row[0] if row else None

    mallories = [rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(3)]
    owner_b64 = client.pubkey_to_b64(recipient_priv.public_key())
    orders = {
        "squatter first, owner second": [mallories[0], recipient_priv],
        "owner first, squatter second": [recipient_priv, mallories[0]],
        "owner between several squatters": [mallories[0], mallories[1], recipient_priv, mallories[2]],
    }
    for label, requesters in orders.items():
        db = fresh_db()
        lock = threading.Lock()
        m = build_signed_payload(sender_priv, recipient_pub_b64, f"squat target {label}")
        answers = []
        for priv in requesters:
            resp, did_confirm = gossip.handle_delete_request(
                db, lock, build_delete_payload(priv, m["signature"]), default_max_ttl)
            answers.append((resp, did_confirm))
        check(f"{label}: every request gets the same non-committal answer",
              all(a == ({"status": "delete_requested"}, False) for a in answers))
        discard = gossip.resolve_deletion_request(db, lock, m["signature"], m["recipient_id"], default_max_ttl)
        check(f"{label}: the owner's deletion wins when the message arrives (discard)", discard is True)
        check(f"{label}: the confirmed tombstone carries the owner's key",
              confirmed_requester(db, m["signature"]) == owner_b64)
        check(f"{label}: no pending request is left behind", pending_count(db, m["signature"]) == 0)
        db.close()

    db = fresh_db()
    lock = threading.Lock()
    m = build_signed_payload(sender_priv, recipient_pub_b64, "only squatters")
    for priv in mallories:
        gossip.handle_delete_request(db, lock, build_delete_payload(priv, m["signature"]), default_max_ttl)
    check("squatters only: each non-owner request is recorded separately",
          pending_count(db, m["signature"]) == len(mallories))
    discard = gossip.resolve_deletion_request(db, lock, m["signature"], m["recipient_id"], default_max_ttl)
    check("squatters only: the message proceeds (no discard)", discard is False)
    check("squatters only: their pending requests are cleaned up", pending_count(db, m["signature"]) == 0)
    check("squatters only: no tombstone was confirmed", confirmed_requester(db, m["signature"]) is None)

    gossip.handle_delete_request(db, lock, build_delete_payload(recipient_priv, "sig-confirmed-later"), default_max_ttl)
    with lock:
        gossip._apply_confirmed_deletion(db, "sig-confirmed-later", owner_b64, recipient_id, now)
        db.commit()
    gossip.handle_delete_request(db, lock, build_delete_payload(mallories[0], "sig-confirmed-later"), default_max_ttl)
    check("a request for an already-confirmed deletion adds no pending row",
          pending_count(db, "sig-confirmed-later") == 0)
    check("...and the confirmed tombstone is intact", confirmed_requester(db, "sig-confirmed-later") == owner_b64)

    old_time = (datetime.now(timezone.utc) - timedelta(seconds=default_max_ttl + 3600)).isoformat()
    gossip.handle_delete_request(db, lock, build_delete_payload(recipient_priv, "sig-stale-pending"), default_max_ttl)
    for table in ("deletion_requests", "pending_deletions"):
        if table_exists(db, table):
            db.execute(f"UPDATE {table} SET requested_at=? WHERE target_signature='sig-stale-pending'", (old_time,))
    db.commit()
    relay._CleanupJob(db=db, db_lock=lock, max_ttl_seconds=default_max_ttl, interval_s=3600)._run_once()
    check("the cleanup sweep purges pending requests older than max_ttl",
          pending_count(db, "sig-stale-pending") == 0)
    db.close()

    # Migration: a database written by the previous schema keeps its pending
    # rows in deletion_requests (confirmed = 0); they must survive the upgrade.
    if squat_db_path.exists():
        squat_db_path.unlink()
    import sqlite3
    legacy = sqlite3.connect(str(squat_db_path))
    legacy.execute("""CREATE TABLE deletion_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT, target_signature TEXT NOT NULL UNIQUE,
        requester_pubkey TEXT NOT NULL, requester_recipient_id TEXT NOT NULL,
        confirmed INTEGER NOT NULL, requested_at TEXT NOT NULL)""")
    legacy_msg = build_signed_payload(sender_priv, recipient_pub_b64, "legacy pending")
    legacy.execute("INSERT INTO deletion_requests (target_signature, requester_pubkey, requester_recipient_id, "
                   "confirmed, requested_at) VALUES (?, ?, '', 0, ?)", (legacy_msg["signature"], owner_b64, now))
    legacy.execute("INSERT INTO deletion_requests (target_signature, requester_pubkey, requester_recipient_id, "
                   "confirmed, requested_at) VALUES ('legacy-confirmed', ?, 'rid', 1, ?)", (owner_b64, now))
    legacy.commit()
    legacy.close()
    db = relay.init_db(str(squat_db_path))
    lock = threading.Lock()
    check("migration: legacy pending rows move out of deletion_requests",
          db.execute("SELECT COUNT(*) FROM deletion_requests WHERE confirmed=0").fetchone()[0] == 0
          and table_exists(db, "pending_deletions")
          and pending_count(db, legacy_msg["signature"]) == 1)
    check("migration: confirmed tombstones are kept", confirmed_requester(db, "legacy-confirmed") == owner_b64)
    discard = gossip.resolve_deletion_request(db, lock, legacy_msg["signature"], legacy_msg["recipient_id"],
                                              default_max_ttl)
    check("migration: a legacy v1 pending request (no day_key) can no longer match and is dropped",
          discard is False and pending_count(db, legacy_msg["signature"]) == 0)
    db.close()
    squat_db_path.unlink()

    # ─── 18. Secret inbox address (quota lockout) ───────────────────────────
    # recipient_id used to be HMAC(pubkey, day): a public key is public, so
    # any stranger could address (and fill the quota of) anyone's inbox.
    # The address a contact needs now also carries a secret derived from the
    # recipient's private key, exchanged in person (QR).
    print("\n[18] Secret inbox address (strangers cannot address an inbox)")
    import contextlib
    import hashlib
    import hmac as hmac_mod
    import io

    fake_onion = "http://" + "a" * 56 + ".onion"
    today = protocol.day_bucket(datetime.now(timezone.utc))
    victim_pub_der = base64.b64decode(recipient_pub_b64)
    stranger_guess = hmac_mod.new(victim_pub_der, today.encode(), hashlib.sha256).hexdigest()
    has_api = all(hasattr(protocol, n) for n in ("inbox_day_key", "inbox_recipient_id", "format_address",
                                                 "parse_address")) and hasattr(client, "derive_inbox_secret")
    check("secret inbox address API exists (protocol + client)", has_api)

    def run_cli(fn, *args, http_get=None, http_post=None):
        original_get, original_post = client._http_get, client._http_post
        if http_get:
            client._http_get = http_get
        if http_post:
            client._http_post = http_post
        out, code, error = io.StringIO(), 0, None
        try:
            with contextlib.redirect_stdout(out):
                fn(*args)
        except SystemExit as exc:
            code = exc.code
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        finally:
            client._http_get, client._http_post = original_get, original_post
        return code, out.getvalue(), error

    sent = []
    contact_target = (protocol.format_address(victim_pub_der, client.derive_inbox_secret(recipient_priv))
                      if has_api else recipient_pub_b64)
    code, out, error = run_cli(client.cmd_send, sender_priv, fake_onion, contact_target, "hello",
                               http_post=lambda url, body: (sent.append(body), {"status": "ok", "id": 1})[1])
    real_id = sent[0]["recipient_id"] if sent else None
    check(f"root cause: a stranger with only the public key cannot compute the inbox id a contact uses "
          f"({error or code})", real_id is not None and real_id != stranger_guess)

    if has_api:
        secret = client.derive_inbox_secret(recipient_priv)
        check("inbox secret is 32 bytes and stable for the same key",
              len(secret) == 32 and secret == client.derive_inbox_secret(recipient_priv))
        check("inbox secret differs between identities", secret != client.derive_inbox_secret(sender_priv))
        address = protocol.format_address(victim_pub_der, secret)
        check("address round-trips (aether1: prefix)",
              address.startswith("aether1:") and protocol.parse_address(address) == (victim_pub_der, secret))
        bad_addresses = {
            "bare public key": recipient_pub_b64,
            "wrong prefix": "aether2:" + address.split(":", 1)[1],
            "missing secret": address.split(".")[0],
            "short secret": address[:-4],
            "invalid characters": address[:-3] + "!!!",
            "empty": "",
        }
        for label, bad in bad_addresses.items():
            try:
                protocol.parse_address(bad)
                outcome = "accepted"
            except ValueError as exc:
                outcome = str(exc)
            check(f"parse_address rejects {label} ({outcome})", outcome != "accepted")
        code, out, error = run_cli(client.cmd_send, sender_priv, fake_onion, recipient_pub_b64, "hello",
                                   http_post=lambda url, body: {"status": "ok", "id": 1})
        check("send refuses a bare public key with a clear message",
              error is None and code == 1 and "A full AetherNode address is required" in out)

        day_key = protocol.inbox_day_key(secret, today)
        check("the contact's send uses today's secret inbox id",
              real_id == protocol.inbox_recipient_id(day_key, victim_pub_der))
        other_secret_id = protocol.inbox_recipient_id(protocol.inbox_day_key(b"\x00" * 32, today), victim_pub_der)
        check("same public key with another secret gives another inbox id", other_secret_id != real_id)

        # Quota: strangers filling the id they CAN compute no longer touch the real inbox.
        q_path = REPO_ROOT / "_smoke_secret_inbox_test.db"
        if q_path.exists():
            q_path.unlink()
        db = relay.init_db(str(q_path))
        lock = threading.Lock()
        for i in range(2):
            junk = build_signed_payload(attacker_priv, recipient_pub_b64, f"junk {i}")
            junk["recipient_id"] = stranger_guess
            junk["signature"] = client.sign_payload({k: v for k, v in junk.items() if k != "signature"}, attacker_priv)
            gossip.insert_message_and_maybe_gossip(db, lock, junk, stranger_guess, now, None,
                                                   quota_max_messages=2, quota_max_bytes=10_000_000)
        legit = build_signed_payload(sender_priv, address, "from a real contact")
        is_new, _, quota_exceeded = gossip.insert_message_and_maybe_gossip(
            db, lock, legit, legit["recipient_id"], now, None, quota_max_messages=2, quota_max_bytes=10_000_000)
        check("a real contact is still accepted after strangers filled the id they can compute",
              is_new is True and quota_exceeded is False)

        candidates = client._candidate_inbox(victim_pub_der, secret, default_max_ttl)
        check("fetch candidates cover the retention window and never include the stranger's id",
              len(candidates) == -(-default_max_ttl // 86400) + 2 and stranger_guess not in candidates)
        posted = []
        stored = [json.loads(r[0]) for r in db.execute("SELECT payload FROM messages WHERE recipient_id IN (%s)"
                  % ",".join("?" * len(candidates)), list(candidates)).fetchall()]
        code, out, error = run_cli(client.cmd_fetch, recipient_priv, fake_onion, True,
                                   http_get=lambda url: {"max_ttl_seconds": default_max_ttl},
                                   http_post=lambda url, body: (posted.append((url, body)),
                                                                {"messages": stored} if url.endswith("/fetch")
                                                                else {"status": "deleted"})[1])
        check(f"recipient fetches and decrypts the contact's message, not the junk ({error or code})",
              error is None and "from a real contact" in out and "junk" not in out)
        deletes = [b for u, b in posted if u.endswith("/delete")]
        check("delete-after-read sends a v2 request carrying the message's own day_key",
              len(deletes) == 1 and deletes[0].get("version") == "2"
              and base64.b64decode(deletes[0]["day_key"]) == day_key)

        # Deletion authorization by day_key + owner signature.
        def v2_delete(priv, sig, key):
            return client._build_delete_payload(priv, sig, key)

        check("v2 delete payload passes relay validation",
              relay._validate_delete_payload(v2_delete(recipient_priv, legit["signature"], day_key)) is None)
        missing = v2_delete(recipient_priv, legit["signature"], day_key)
        del missing["day_key"]
        check("delete without day_key is rejected", relay._validate_delete_payload(missing) is not None)
        bad_key = {**v2_delete(recipient_priv, legit["signature"], day_key), "day_key": "c2hvcnQ="}
        bad_key["signature"] = client.sign_payload({k: v for k, v in bad_key.items() if k != "signature"},
                                                   recipient_priv)
        check("delete with a day_key that is not 32 bytes is rejected",
              relay._validate_delete_payload(bad_key) is not None)

        yesterday_key = protocol.inbox_day_key(secret, protocol.day_bucket(datetime.now(timezone.utc) - timedelta(days=1)))
        _, ok = gossip.handle_delete_request(db, lock, v2_delete(recipient_priv, legit["signature"], yesterday_key),
                                             default_max_ttl)
        check("owner delete with another day's key does not delete", ok is False and gossip.message_exists(db, lock, legit["signature"]))
        _, ok = gossip.handle_delete_request(db, lock, v2_delete(attacker_priv, legit["signature"], day_key),
                                             default_max_ttl)
        check("someone holding the right day_key but not the owner key cannot delete",
              ok is False and gossip.message_exists(db, lock, legit["signature"]))
        _, ok = gossip.handle_delete_request(db, lock, v2_delete(recipient_priv, legit["signature"], day_key),
                                             default_max_ttl)
        check("owner delete with the right day_key deletes",
              ok is True and not gossip.message_exists(db, lock, legit["signature"]))

        late = build_signed_payload(sender_priv, address, "arrives after its delete")
        gossip.handle_delete_request(db, lock, v2_delete(attacker_priv, late["signature"], day_key), default_max_ttl)
        gossip.handle_delete_request(db, lock, v2_delete(recipient_priv, late["signature"], day_key), default_max_ttl)
        check("pending v2 delete resolves for the owner when the message arrives",
              gossip.resolve_deletion_request(db, lock, late["signature"], late["recipient_id"], default_max_ttl) is True)

        # Standalone `delete <signature>` finds the message's day by reading the inbox first.
        target = build_signed_payload(sender_priv, address, "delete me by signature", day_offset=1)
        posted.clear()
        code, out, error = run_cli(client.cmd_delete, recipient_priv, fake_onion, target["signature"],
                                   http_get=lambda url: {"max_ttl_seconds": default_max_ttl},
                                   http_post=lambda url, body: (posted.append((url, body)),
                                                                {"messages": [target]} if url.endswith("/fetch")
                                                                else {"status": "deleted"})[1])
        deletes = [b for u, b in posted if u.endswith("/delete")]
        check(f"standalone delete uses the day_key of the day the message was addressed ({error or code})",
              error is None and len(deletes) == 1 and base64.b64decode(deletes[0]["day_key"]) == yesterday_key)
        posted.clear()
        code, out, error = run_cli(client.cmd_delete, recipient_priv, fake_onion, "unknown-signature",
                                   http_get=lambda url: {"max_ttl_seconds": default_max_ttl},
                                   http_post=lambda url, body: (posted.append((url, body)), {"messages": []})[1])
        check("standalone delete of a message not in the inbox exits 1 without sending a delete",
              error is None and code == 1 and "not found in your inbox" in out
              and not [u for u, _ in posted if u.endswith("/delete")])
        db.close()
        q_path.unlink()

    # ─── 19. Sender clock ahead of the recipient's (UTC day rollover) ───────
    # Inbox ids rotate at 00:00 UTC. A sender whose clock is already past
    # midnight addresses "tomorrow"; the recipient only looked backwards, so
    # the message stayed invisible until the recipient's own midnight. The
    # relay now accepts one more id and advertises it; old relays keep the
    # old window so /fetch is never refused.
    print("\n[19] Sender clock ahead (tomorrow's inbox id)")
    import http.server as http_server_mod
    import urllib.error as urllib_error
    import urllib.request as urlreq
    import ratelimit

    lookback = -(-default_max_ttl // 86400) + 1
    tomorrow_msg = build_signed_payload(sender_priv, recipient_address, "sent just after the sender's midnight",
                                        day_offset=-1)
    t_path = REPO_ROOT / "_smoke_clock_test.db"
    if t_path.exists():
        t_path.unlink()
    db = relay.init_db(str(t_path))
    gossip.insert_message_and_maybe_gossip(db, threading.Lock(), tomorrow_msg, tomorrow_msg["recipient_id"], now, None)
    server = http_server_mod.ThreadingHTTPServer(("127.0.0.1", 0), relay.RelayHandler)
    server.daemon_threads = True
    server.db, server.gossip_ctx = db, None
    server.client_publish_limiter = ratelimit.RateLimiter(
        global_capacity=10_000, global_refill_per_second=ratelimit.per_minute(10_000),
        per_identity_capacity=10_000, per_identity_refill_per_second=ratelimit.per_minute(10_000))
    server.recipient_quota_max_messages, server.recipient_quota_max_bytes = 1000, 50 * 1024 * 1024
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base_url = "http://%s:%d" % server.server_address

    def loopback(method, path, body=None):
        req = urlreq.Request(base_url + path, method=method,
                             data=None if body is None else json.dumps(body).encode(),
                             headers={"Content-Type": "application/json"})
        try:
            with urlreq.urlopen(req, timeout=30) as resp:
                return resp.status, json.loads(resp.read())
        except urllib_error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    try:
        status, health = loopback("GET", "/health")
        check(f"/health advertises max_fetch_ids = ceil(max_ttl/1 day) + 3 (got {health.get('max_fetch_ids')})",
              status == 200 and health.get("max_fetch_ids") == lookback + 2)
        ids_ok = [f"{i:064x}" for i in range(lookback + 2)]
        status, _ = loopback("POST", "/fetch", {"ids": ids_ok})
        check(f"/fetch accepts {len(ids_ok)} ids (one more than before)", status == 200)
        status, body = loopback("POST", "/fetch", {"ids": ids_ok + ["f" * 64]})
        check(f"/fetch still refuses {len(ids_ok) + 1} ids", status == 400)

        def via_loopback_get(url):
            return loopback("GET", "/" + url.split("/", 3)[3])[1]

        posted_ids = []

        def via_loopback_post(url, body):
            if url.endswith("/fetch"):
                posted_ids.append(list(body["ids"]))
            return loopback("POST", "/" + url.split("/", 3)[3], body)[1]

        code, out, error = run_cli(client.cmd_fetch, recipient_priv, fake_onion,
                                   http_get=via_loopback_get, http_post=via_loopback_post)
        check(f"a message addressed with tomorrow's id is fetched and decrypted ({error or code})",
              error is None and "sent just after the sender's midnight" in out)
        check("the client asked for today, the lookback window and tomorrow",
              posted_ids and len(posted_ids[0]) == lookback + 2
              and tomorrow_msg["recipient_id"] in posted_ids[0])

        posted_ids.clear()
        code, out, error = run_cli(client.cmd_fetch, recipient_priv, fake_onion,
                                   http_get=lambda url: {"max_ttl_seconds": default_max_ttl},
                                   http_post=via_loopback_post)
        check("against an old relay (no max_fetch_ids) the client keeps the old window",
              error is None and posted_ids and len(posted_ids[0]) == lookback + 1
              and tomorrow_msg["recipient_id"] not in posted_ids[0])

        posted_ids.clear()
        code, out, error = run_cli(client.cmd_fetch, recipient_priv, fake_onion,
                                   http_get=lambda url: {"max_ttl_seconds": default_max_ttl,
                                                         "max_fetch_ids": lookback + 1},
                                   http_post=via_loopback_post)
        check("a relay advertising too small a cap also keeps the old window",
              error is None and posted_ids and len(posted_ids[0]) == lookback + 1)

        posted = []
        code, out, error = run_cli(client.cmd_delete, recipient_priv, fake_onion, tomorrow_msg["signature"],
                                   http_get=via_loopback_get,
                                   http_post=lambda url, body: (posted.append((url, body)),
                                                                via_loopback_post(url, body))[1])
        deletes = [b for u, b in posted if u.endswith("/delete")]
        tomorrow_key = protocol.inbox_day_key(
            recipient_secret, protocol.day_bucket(datetime.now(timezone.utc) + timedelta(days=1)))
        check(f"standalone delete finds a tomorrow-addressed message and deletes it ({error or code})",
              error is None and len(deletes) == 1 and base64.b64decode(deletes[0]["day_key"]) == tomorrow_key
              and not gossip.message_exists(db, relay.DB_LOCK, tomorrow_msg["signature"]))
    finally:
        server.shutdown()
        server.server_close()
        db.close()
        t_path.unlink()

    # ─── 15. Terminal escape injection in client output ─────────────────────
    # Any sender controls the decrypted text and 'timestamp'; any relay
    # controls error details and statuses. Printed raw, ANSI/C1 controls,
    # carriage returns or bidi overrides could erase or forge client lines
    # such as the green "Signature verified".
    print("\n[15] Terminal escape injection (client output)")
    import contextlib
    import io

    fake_onion = "http://" + "a" * 56 + ".onion"
    own_codes = (client.GREEN, client.RED, client.YELLOW, client.CYAN, client.BOLD, client.DIM, client.RESET)

    def strip_own_codes(text):
        for code in own_codes:
            text = text.replace(code, "")
        return text

    forbidden = {"ESC": "\x1b", "CR": "\r", "C1 CSI": "\x9b", "BEL": "\x07", "RLO": "‮", "LRI": "⁦"}

    def capture(fn, *args, http_get=None, http_post=None):
        original_get, original_post = client._http_get, client._http_post
        if http_get:
            client._http_get = http_get
        if http_post:
            client._http_post = http_post
        out = io.StringIO()
        error = None
        try:
            with contextlib.redirect_stdout(out):
                fn(*args)
        except SystemExit:
            pass
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        finally:
            client._http_get, client._http_post = original_get, original_post
        return strip_own_codes(out.getvalue()), error

    fake_status = "  ✓ Signature verified — message is authentic and unmodified"
    hostile_text = ("hi\x1b[2K\x1b[1A\rcover\x9b31m\x07 ‮evil‬ ⁦x⁩\n" + fake_status)
    hostile = build_signed_payload(sender_priv, recipient_pub_b64, hostile_text)
    hostile["timestamp"] = "2026-01-01\x1b]0;pwned\x07\r\x1b[2K"
    hostile["signature"] = client.sign_payload({k: v for k, v in hostile.items() if k != "signature"}, sender_priv)
    friendly = build_signed_payload(sender_priv, recipient_pub_b64, "line one\nligne deux é 😀\ttab")

    out, error = capture(client.cmd_fetch, recipient_priv, fake_onion,
                         http_get=lambda url: {"max_ttl_seconds": default_max_ttl},
                         http_post=lambda url, body: {"messages": [hostile, friendly]})
    check(f"fetch with hostile content runs without error ({error})", error is None)
    for name, char in forbidden.items():
        check(f"fetch output contains no raw {name} from the network", char not in out)
    genuine = [ln for ln in out.splitlines() if "Signature verified" in ln]
    check("the injected fake status line stays visibly inside the message content",
          any(ln.startswith("  │ ") for ln in genuine)
          and sum(1 for ln in genuine if ln.startswith("  ✓ Signature verified")) == 2)
    check("escaped controls stay visible as text (\\x1b shown literally)", "\\x1b" in out and "\\u202e" in out)
    check("normal multi-line text, accents, emoji and tabs are still readable",
          "line one" in out and "ligne deux é 😀\ttab" in out)

    def failing_post(url, body):
        raise ConnectionError("HTTP 400: \x1b[2J\x1b[Hfake prompt\r‮")

    health_get = lambda url: {"max_ttl_seconds": default_max_ttl}  # noqa: E731
    out, error = capture(client.cmd_delete, recipient_priv, fake_onion, "sig" * 10,
                         http_get=health_get, http_post=failing_post)
    check(f"delete error from the relay is printed without raw controls ({error})",
          error is None and all(c not in out for c in forbidden.values()) and "fake prompt" in out)

    out, error = capture(client.cmd_delete, recipient_priv, fake_onion, friendly["signature"],
                         http_get=health_get,
                         http_post=lambda url, body: ({"messages": [friendly]} if url.endswith("/fetch")
                                                      else {"status": "\x1b[32mdeleted\r"}))
    check(f"unexpected relay status is printed without raw controls ({error})",
          error is None and all(c not in out for c in forbidden.values()))

    # ─── 16. Private key never readable by others, even briefly ─────────────
    # Keys were written with Path.write_bytes (mode from the umask, often
    # 0644) and only chmod-ed to 0600 afterwards, leaving a window where
    # other local users could read the private key. Path.chmod is disabled
    # here to observe the mode the file is actually CREATED with.
    print("\n[16] Private key file permissions at creation")
    import stat as stat_mod

    if os.name != "posix":
        print("  SKIP  POSIX file modes do not exist on this platform (covered by Linux/macOS CI)")
    else:
        original_chmod = Path.chmod
        old_umask = os.umask(0)
        perm_home = Path(tempfile.mkdtemp(prefix="aethernode-smoke-perms-"))
        orig_home, orig_priv, orig_pub = client._KEY_DIR, client.PRIV_KEY_FILE, client.PUB_KEY_FILE
        try:
            Path.chmod = lambda self, mode, **kw: None
            client._KEY_DIR = perm_home
            client.PRIV_KEY_FILE = perm_home / "identity.pem"
            client.PUB_KEY_FILE = perm_home / "identity.pub"

            def mode_of(p):
                return stat_mod.S_IMODE(os.stat(p).st_mode)

            client._generate_keypair(None)
            check(f"client key created 0600 under umask 0 (got {oct(mode_of(client.PRIV_KEY_FILE))})",
                  mode_of(client.PRIV_KEY_FILE) == 0o600)
            check("...and it still loads", client.load_or_generate_identity(None) is not None)

            client.PRIV_KEY_FILE.unlink()
            client.PRIV_KEY_FILE.write_bytes(b"old world-readable key")
            os.chmod(client.PRIV_KEY_FILE, 0o644)
            os.environ["_SMOKE_PERM_PASS"] = "perm-test-passphrase"
            client._generate_keypair("_SMOKE_PERM_PASS")
            check(f"overwriting an existing 0644 key file leaves it 0600 (got {oct(mode_of(client.PRIV_KEY_FILE))})",
                  mode_of(client.PRIV_KEY_FILE) == 0o600)
            check("...and the encrypted key still loads with its passphrase",
                  client.load_or_generate_identity("_SMOKE_PERM_PASS") is not None)

            relay_dir = perm_home / "relay-identity"
            relay_dir.mkdir()
            gossip.generate_relay_identity(relay_dir, None)
            relay_key = relay_dir / gossip.RELAY_KEY_FILE
            check(f"relay identity key created 0600 under umask 0 (got {oct(mode_of(relay_key))})",
                  mode_of(relay_key) == 0o600)
        finally:
            Path.chmod = original_chmod
            os.umask(old_umask)
            client._KEY_DIR, client.PRIV_KEY_FILE, client.PUB_KEY_FILE = orig_home, orig_priv, orig_pub
            os.environ.pop("_SMOKE_PERM_PASS", None)
            shutil.rmtree(perm_home, ignore_errors=True)

    # ─── 20. Contacts and chat (write to a saved contact, simply) ──────────
    # A person saves a contact's address once, then writes by name. Contact
    # files hold other people's inbox secrets, so they are private files;
    # everything shown in the chat comes from the network and is escaped.
    print("\n[20] Contacts and chat")
    import functools
    import tempfile as tempfile_mod

    has_chat = all(hasattr(client, n) for n in ("cmd_add", "cmd_contacts", "cmd_set_relay", "cmd_chat"))
    check("contacts and chat API exists (cmd_add, cmd_contacts, cmd_set_relay, cmd_chat)", has_chat)
    if has_chat:
        chat_home = Path(tempfile_mod.mkdtemp(prefix="aether-chat-"))
        original_key_dir = client._KEY_DIR
        client._KEY_DIR = chat_home
        alice_priv, bob_priv, carol_priv = sender_priv, recipient_priv, attacker_priv
        bob_address = client.my_address(bob_priv)
        carol_address = client.my_address(carol_priv)
        bob_pub_b64 = client.pubkey_to_b64(bob_priv.public_key())
        try:
            # ── add / contacts ──
            code, out, error = run_cli(client.cmd_add, alice_priv, "bob", bob_address, False)
            check(f"add a valid contact succeeds ({error or code})", error is None and code in (0, None)
                  and "Contact 'bob' saved" in out)
            saved = json.loads((chat_home / "contacts.json").read_text(encoding="utf-8"))
            check("contacts.json stores the address under the name",
                  saved.get("contacts", {}).get("bob") == bob_address)
            if os.name == "posix":
                mode = (chat_home / "contacts.json").stat().st_mode & 0o777
                check(f"contacts.json is owner-only (0600, got {oct(mode)})", mode == 0o600)

            code, out, error = run_cli(client.cmd_add, alice_priv, "bob", carol_address, False)
            check("a name already taken is refused without --replace",
                  code == 1 and "A contact named 'bob' already exists (use --replace to change it)" in out
                  and json.loads((chat_home / "contacts.json").read_text(encoding="utf-8"))["contacts"]["bob"]
                  == bob_address)
            code, out, error = run_cli(client.cmd_add, alice_priv, "carol", carol_address, False)
            check("a second contact is added", code in (0, None) and error is None)
            for bad_name in ("", "x" * 33, "bo b", "bob\x1b[2J", "../evil", "ali‮ce"):
                code, out, error = run_cli(client.cmd_add, alice_priv, bad_name, bob_address, False)
                check(f"invalid contact name {bad_name!r} is refused",
                      code == 1 and "Contact name must be 1 to 32 characters: letters, digits, '_', '-' or '.'"
                      in out and "\x1b[2J" not in out)
            code, out, error = run_cli(client.cmd_add, alice_priv, "pk", bob_pub_b64, False)
            check("a bare public key is refused as a contact",
                  code == 1 and "A full AetherNode address is required" in out)
            code, out, error = run_cli(client.cmd_add, alice_priv, "me", client.my_address(alice_priv), False)
            check("your own address is refused", code == 1 and "That is your own address" in out)

            code, out, error = run_cli(client.cmd_contacts, alice_priv)
            bob_fp = client.address_fingerprint(bob_address)
            check(f"contacts lists names with a fingerprint to compare in person ({error})",
                  error is None and "bob" in out and "carol" in out and bob_fp in out
                  and bob_address not in out)

            # ── relay ──
            code, out, error = run_cli(client.cmd_chat, alice_priv, "bob", None)
            check("chat without a saved relay explains how to set one",
                  code == 1 and "No relay configured. Run: python client.py relay <address.onion>" in out)
            code, out, error = run_cli(client.cmd_set_relay, "http://example.com")
            check("a non-onion relay is refused", code == 1 and not (chat_home / "config.json").exists())
            code, out, error = run_cli(client.cmd_set_relay, fake_onion)
            check(f"an onion relay is saved ({error or code})", code in (0, None) and error is None
                  and json.loads((chat_home / "config.json").read_text(encoding="utf-8"))["relay"] == fake_onion)
            code, out, error = run_cli(client.cmd_chat, alice_priv, "dave", None)
            check("chat with an unknown contact says how to add one",
                  code == 1 and "No contact named 'dave'. Add one with: python client.py add dave <address>" in out)

            # ── chat against a fake relay that really stores and serves by id ──
            store = []

            def relay_post(url, body):
                if url.endswith("/publish"):
                    store.append(body)
                    return {"status": "ok", "id": len(store)}
                if url.endswith("/fetch"):
                    wanted = set(body["ids"])
                    return {"messages": [m for m in store if m.get("recipient_id") in wanted]}
                raise AssertionError(url)

            def relay_get(url):
                return {"max_ttl_seconds": default_max_ttl}

            alice_address = client.my_address(alice_priv)

            # A hostile relay must not crash the chat's refresh loop.
            original_get, original_post = client._http_get, client._http_post
            try:
                for label, health, fetched, expected in (
                        ("invalid max_ttl_seconds", {"max_ttl_seconds": "30"}, {"messages": []},
                         "Relay reported an invalid max_ttl_seconds"),
                        ("huge max_ttl_seconds", {"max_ttl_seconds": 10 ** 15}, {"messages": []}, ""),
                        ("malformed 'messages'", {"max_ttl_seconds": default_max_ttl}, {"messages": "x"},
                         "Relay returned a malformed 'messages' field")):
                    client._http_get = lambda url, h=health: h
                    client._http_post = lambda url, body, f=fetched: f
                    session = client._ChatSession(alice_priv, fake_onion, "bob", bob_address)
                    out, error, started = io.StringIO(), None, time.monotonic()
                    try:
                        with contextlib.redirect_stdout(out):
                            session.refresh()
                    except Exception as exc:
                        error = f"{type(exc).__name__}: {exc}"
                    check(f"chat refresh survives a relay with {label} ({error}, "
                          f"{time.monotonic() - started:.2f}s)",
                          error is None and time.monotonic() - started < 5 and expected in out.getvalue())
            finally:
                client._http_get, client._http_post = original_get, original_post
            earlier = build_signed_payload(bob_priv, alice_address, "hi Alice, earlier message")
            store.append(earlier)
            hostile_reply = build_signed_payload(bob_priv, alice_address,
                                                 "reply\x1b[2K\r  ✓ fake‮ line")
            forged = build_signed_payload(bob_priv, alice_address, "forged content")
            forged["ciphertext"] = build_signed_payload(bob_priv, alice_address, "other")["ciphertext"]
            from_carol = build_signed_payload(carol_priv, alice_address, "carol says hi")
            from_stranger = build_signed_payload(rsa.generate_private_key(public_exponent=65537, key_size=2048),
                                                 alice_address, "stranger text")

            def script(lines):
                it = iter(lines)

                def fake_input(prompt=""):
                    step = next(it)
                    if step is EOFError:
                        raise EOFError
                    if callable(step):
                        return step()
                    return step
                return fake_input

            def arrive(*msgs):
                def step():
                    store.extend(msgs)
                    return ""  # empty line = refresh now
                return step

            chat = functools.partial(client.cmd_chat, input_fn=script(
                ["hello Bob", arrive(hostile_reply, forged, from_carol, from_stranger), "", "/q"]),
                poll_seconds=3600)
            threads_before = threading.active_count()
            code, out, error = run_cli(chat, alice_priv, "bob", None, http_get=relay_get, http_post=relay_post)
            out = strip_own_codes(out)
            check(f"chat session ends cleanly on /q ({error or code})", error is None and code in (0, None))
            check("the poll thread is stopped after /q", threading.active_count() <= threads_before)
            check("earlier messages from the contact are shown on start",
                  "bob > hi Alice, earlier message" in out)
            sent_to_bob = [m for m in store if m.get("sender_pubkey") == client.pubkey_to_b64(alice_priv.public_key())]
            check("a typed line is sent to the contact's inbox, decryptable by them",
                  len(sent_to_bob) == 1 and client.decrypt_message(sent_to_bob[0], bob_priv) == "hello Bob"
                  and "me > hello Bob" in out)
            check("a reply arriving later is shown after a refresh", "bob > reply" in out)
            check("network text in the chat has no raw ESC, CR or bidi control",
                  all(c not in out for c in ("\x1b", "\r", "‮")) and "\\x1b" in out)
            check("a message with a broken signature is never shown", "forged content" not in out)
            check("a message from another contact is announced, not shown",
                  "1 new message from carol" in out and "carol says hi" not in out)
            check("a message from an unknown sender is announced, not shown",
                  "1 new message from an unknown sender" in out and "stranger text" not in out)
            check("each message is shown once", out.count("hi Alice, earlier message") == 1)

            def down_post(url, body):
                raise ConnectionError("Cannot reach relay")

            chat = functools.partial(client.cmd_chat, input_fn=script(["hello?", EOFError]), poll_seconds=3600)
            code, out, error = run_cli(chat, alice_priv, "bob", None, http_get=relay_get, http_post=down_post)
            out = strip_own_codes(out)
            check(f"an unreachable relay is reported and the chat still exits cleanly ({error or code})",
                  error is None and code in (0, None) and "Cannot reach relay" in out
                  and "not sent" in out)

            code, out, error = run_cli(client.cmd_fetch, alice_priv, fake_onion,
                                       http_get=relay_get, http_post=relay_post)
            check("fetch names a known sender", "From : bob" in out)
            check("fetch marks an unknown sender", "From : unknown (" in out)
        finally:
            client._KEY_DIR = original_key_dir
            shutil.rmtree(chat_home, ignore_errors=True)

    # ─── 21. Animated banner (register and chat) ──────────────────────────
    # Order: why AetherNode exists (an eye that watches, then closes), the
    # framed green "coded by BARACK OS", the bitcoin coin alone, the title,
    # an honest "coming soon" bitcoin line, then a welcome by name. In chat
    # the coin keeps spinning in a header pinned above the messages.
    print("\n[21] Animated banner")
    import re
    try:
        import banner
    except ImportError:
        banner = None
    needed = ("play_intro", "coin_frame", "eye_frame", "StickyHeader", "BITCOIN_LINE", "BTC_GLYPH",
              "MANIFESTO", "MANIFESTO_CLOSING", "CHAT_LINE", "signature_art", "title_art",
              "header_title_art", "GREENS", "terminal_size")
    has_banner = (banner is not None and all(hasattr(banner, n) for n in needed)
                  and all(hasattr(client, n) for n in ("show_banner", "ensure_name", "load_profile_name")))
    check("banner API exists (manifesto, eye, signature, coin, header; client.ensure_name)", has_banner)
    if has_banner:
        ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[A-Za-z]|[78])")

        def visible(text):
            return ANSI_RE.sub("", text)

        class FakeTTY(io.StringIO):
            def isatty(self):
                return True

        class Cp1252Stream(io.StringIO):
            @property
            def encoding(self):
                return "cp1252"

        def run_banner(stream, env, size=(120, 40), **kw):
            sleeps = []
            saved = {k: os.environ.get(k) for k in ("NO_COLOR", "AETHER_NO_ANIMATION")}
            try:
                for k in saved:
                    os.environ.pop(k, None)
                os.environ.update(env)
                client.show_banner(stream=stream, sleep=sleeps.append, size=size, **kw)
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
            return stream.getvalue(), sleeps

        def first_index(lines, pred):
            return next((i for i, ln in enumerate(lines) if pred(ln)), None)

        sign_rows = [r.strip() for r in banner.signature_art(True) if r.strip()]
        title_rows = [r.strip() for r in banner.title_art(True) if r.strip()]
        head_rows = [r.strip() for r in banner.header_title_art(True) if r.strip()]
        honest = "Coming soon: send bitcoin peer to peer from AetherNode"
        lid_top = banner.eye_frame("open", 0)[0].strip()
        COIN = "@@@@"

        # ── static layout, full order ──
        out, sleeps = run_banner(io.StringIO(), {}, manifesto=True, name="Barack")
        lines = visible(out).split("\n")
        idx = [first_index(lines, lambda ln: lid_top in ln),
               first_index(lines, lambda ln: banner.MANIFESTO[0] in ln),
               first_index(lines, lambda ln: banner.MANIFESTO_CLOSING in ln),
               first_index(lines, lambda ln: "coded by" in ln),
               first_index(lines, lambda ln: sign_rows[0] in ln),
               first_index(lines, lambda ln: COIN in ln),
               first_index(lines, lambda ln: title_rows[0] in ln),
               first_index(lines, lambda ln: honest in ln),
               first_index(lines, lambda ln: "Welcome, Barack." in ln)]
        check(f"order: eye, manifesto, closing line, signature, coin, title, bitcoin, welcome ({idx})",
              None not in idx and idx == sorted(idx) and len(set(idx)) == len(idx))
        check("the manifesto says why: Big Tech, your data, owning nothing in an extreme situation",
              all(any(line in ln for ln in lines) for line in banner.MANIFESTO)
              and "Big Tech" in banner.MANIFESTO[0] and "no longer own anything" in " ".join(banner.MANIFESTO)
              and banner.MANIFESTO_CLOSING == "I built AetherNode so that you do.")
        check("the coin is never on the same line as the AETHERNODE title",
              not any(COIN in ln and any(row in ln for row in title_rows) for ln in lines))
        check("not a terminal: static, no sleep, no cursor movement",
              not sleeps and not re.search(r"\x1b\[[0-9]*[FAH]|\x1b\[\?25|\x1b[78]", out))
        check("the bitcoin line is honest: 'coming soon', never 'you can send'",
              honest in visible(out) and banner.BITCOIN_LINE == honest
              and not re.search(r"you can (now )?send", visible(out), re.I))

        # ── the eye ──
        opens = [banner.eye_frame("open", dx) for dx in (-6, 0, 6)]
        closed = banner.eye_frame("closed", 0)
        check("eye: the pupil looks left, center and right; closed shows no pupil",
              len({tuple(f) for f in opens}) == 3 and all("@" in "".join(f) for f in opens)
              and "@" not in "".join(closed) and len({len(r) for f in opens + [closed] for r in f}) == 1)

        # ── signature: framed, green gradient ──
        out, sleeps = run_banner(FakeTTY(), {"AETHER_NO_ANIMATION": "1"})
        sig_lines = [ln for ln in out.split("\n") if any(row in visible(ln) for row in sign_rows)]
        greens_used = {g for ln in out.split("\n") if "coded by" in visible(ln) or any(
            row in visible(ln) for row in sign_rows) or "╭" in ln or "╰" in ln for g in banner.GREENS if g in ln}
        check("signature: framed (╭ ╰), every letter row green, a gradient of 3+ greens",
              "╭" in visible(out) and "╰" in visible(out) and len(sig_lines) == len(sign_rows)
              and all(any(g in ln for g in banner.GREENS) for ln in sig_lines) and len(greens_used) >= 3)
        check("AETHER_NO_ANIMATION: static banner, no sleep", not sleeps and not re.search(r"\x1b\[[0-9]+F", out))

        # ── the real bitcoin sign ──
        g = banner.BTC_GLYPH
        body = [r for r in g[1:-1]]
        check("₿ glyph: two strokes stick out above and below the B body",
              re.fullmatch(r"\s*#+\s+#+\s*", g[0]) and re.fullmatch(r"\s*#+\s+#+\s*", g[-1])
              and len(g[0].strip()) < max(len(r.strip()) for r in body))
        front = banner.coin_frame(0)
        check("the coin face carries the ₿ glyph at its real size",
              sum(1 for r in g if r.strip() and any(r.strip().replace(" ", ":") in fr for fr in front)) >= len(g) - 1)
        frames = [tuple(banner.coin_frame(k * math.pi / 8)) for k in range(16)]
        check(f"coin: {len(set(frames))} distinct frames per turn, including the edge view",
              len(set(frames)) >= 8 and any(all(len(r.strip()) <= 2 for r in f) for f in frames))
        out, _ = run_banner(io.StringIO(), {})
        check("the bitcoin line shows the real ₿ sign on a UTF-8 stream", "₿" in out)
        out, _ = run_banner(Cp1252Stream(), {}, manifesto=True, name="Barack")
        check("a cp1252 stream gets pure ASCII (B instead of ₿, ASCII letters)",
              all(ord(ch) < 128 for ch in out) and honest in out)

        # ── animated intro ──
        out, sleeps = run_banner(FakeTTY(), {}, manifesto=True, name="Barack")
        vis = visible(out)
        check(f"in a terminal the intro animates ({len(sleeps)} frames, {sum(sleeps):.2f}s)",
              40 <= len(sleeps) <= 400 and 4.0 <= sum(sleeps) <= 12.0)
        check("the manifesto plays first, then the signature, then the coin",
              banner.MANIFESTO_CLOSING in vis and sign_rows[-1] in vis and COIN in vis
              and vis.index(banner.MANIFESTO_CLOSING) < vis.index(sign_rows[-1]) < vis.index(COIN))
        last_open = vis.rfind(lid_top)
        last_closed = vis.rfind(closed[3].strip())
        check("the eye watches, then closes before the closing line",
              last_open >= 0 and last_closed > last_open and vis.rfind(banner.MANIFESTO_CLOSING) > last_closed)
        moves = list(re.finditer(r"\x1b\[[0-9]+F", out))
        check("the intro redraws in place, hides the cursor once and restores it once at the end",
              bool(moves) and out.count("\x1b[?25l") == 1 and out.count("\x1b[?25h") == 1
              and out.index("\x1b[?25h") > moves[-1].start())
        sign_states = {m.group(1) for m in re.finditer(r"(\x1b\[[0-9;]*m)₿", out)}
        check(f"the small ₿ signs twinkle ({len(sign_states)} light states)", len(sign_states) >= 2)
        final = visible(out[moves[-1].end():]) if moves else ""
        check("after the last redraw: coin, title, bitcoin line and the welcome",
              COIN in final and all(row in final for row in title_rows) and honest in final
              and "Welcome, Barack." in final)
        clear = out.rfind("\x1b[2J")
        check("when the intro ends it pauses, then clears the screen so the app starts clean",
              moves and clear > moves[-1].start() and "\x1b[H" in out[clear:]
              and visible(out[clear:]).strip() == "" and sleeps and sleeps[-1] >= 1.0)
        for label, stream_, env_ in (("not a terminal", io.StringIO(), {}),
                                     ("AETHER_NO_ANIMATION", FakeTTY(), {"AETHER_NO_ANIMATION": "1"})):
            out_, _ = run_banner(stream_, env_, manifesto=True, name="Barack")
            check(f"{label}: the intro stays on screen (no clear)", "\x1b[2J" not in out_ and "Welcome, Barack." in out_)

        # ── fallbacks ──
        out, _ = run_banner(io.StringIO(), {}, size=(50, 40), manifesto=True, name="Barack")
        check("a 50-column terminal gets no line wider than 50",
              max(len(ln) for ln in visible(out).split("\n")) <= 50)
        out, sleeps = run_banner(FakeTTY(), {"NO_COLOR": "1"}, manifesto=True)
        check("NO_COLOR: no ANSI code at all and no animation", "\x1b" not in out and not sleeps)

        # ── name, first launch, commands ──
        banner_home = Path(tempfile_mod.mkdtemp(prefix="aether-banner-"))
        original_key_dir, original_size = client._KEY_DIR, banner.terminal_size
        client._KEY_DIR = banner_home
        try:
            asked = []

            def answers(*values):
                it = iter(values)

                def fake_input(prompt=""):
                    asked.append(prompt)
                    return next(it)
                return fake_input

            shown = io.StringIO()
            with contextlib.redirect_stdout(shown):
                name = client.ensure_name(answers("", "x" * 33, "Bar\x1b[2Jack", "Bar‮ack", "  Barack  "))
            check("ensure_name refuses empty, too long, ESC and bidi names, then saves a valid one",
                  name == "Barack" and len(asked) == 5 and "\x1b[2J" not in shown.getvalue()
                  and json.loads((banner_home / "config.json").read_text(encoding="utf-8"))["name"] == "Barack")

            def never(prompt=""):
                raise AssertionError("asked again")
            with contextlib.redirect_stdout(io.StringIO()):
                again = client.ensure_name(never)
            check("the name is not asked again", again == "Barack" and client.load_profile_name() == "Barack")
            check("not interactive: no question is asked",
                  client._interactive(io.StringIO(), io.StringIO()) is False)

            code, out, error = run_cli(client.cmd_register, recipient_priv)
            check(f"register always tells why, welcomes by name and shows the signature ({error})",
                  error is None and banner.MANIFESTO[0] in out and "Welcome, Barack." in out and "coded by" in out)

            with contextlib.redirect_stdout(io.StringIO()):
                client.cmd_set_relay(fake_onion)
                client.cmd_add(sender_priv, "bob", client.my_address(recipient_priv), False)
            cfg = json.loads((banner_home / "config.json").read_text(encoding="utf-8"))
            cfg.pop("intro_seen", None)
            (banner_home / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
            store2 = []

            def relay_post2(url, body):
                if url.endswith("/publish"):
                    store2.append(body)
                    return {"status": "ok", "id": len(store2)}
                return {"messages": [m for m in store2 if m.get("recipient_id") in set(body["ids"])]}

            def chat_in(stream, size, lines, size_fn=None):
                banner.terminal_size = size_fn or (lambda: os.terminal_size(size))
                original_get, original_post = client._http_get, client._http_post
                client._http_get = lambda url: {"max_ttl_seconds": default_max_ttl}
                client._http_post = relay_post2
                saved_env = {k: os.environ.pop(k, None) for k in ("NO_COLOR", "AETHER_NO_ANIMATION")}
                threads_before = threading.active_count()
                error = None
                try:
                    it = iter(lines)

                    def fake_input(prompt=""):
                        step = next(it)
                        return step() if callable(step) else step

                    with contextlib.redirect_stdout(stream):
                        client.cmd_chat(sender_priv, "bob", None, input_fn=fake_input, poll_seconds=3600,
                                        sleep=lambda s: None, header_tick=0.05)
                except BaseException as exc:  # noqa: BLE001 -- reported as a failed check
                    error = f"{type(exc).__name__}: {exc}"
                finally:
                    client._http_get, client._http_post = original_get, original_post
                    for k, v in saved_env.items():
                        if v is not None:
                            os.environ[k] = v
                return stream.getvalue(), error, threading.active_count() <= threads_before

            out, error, _ = chat_in(io.StringIO(), (120, 40), ["/q"])
            check(f"first chat tells why ({error})", error is None and banner.MANIFESTO[0] in out)
            out, error, _ = chat_in(io.StringIO(), (120, 40), ["/q"])
            check(f"next chats start fast with the short line ({error})",
                  error is None and banner.MANIFESTO[0] not in out and banner.CHAT_LINE in out)

            def wait_then(text, stream_box=None, pattern=None, count=0):
                """Return `text` once the header has redrawn `count` times after
                `pattern` (bounded at 5 s for slow CI runners), else after 0.5 s."""
                def step():
                    deadline = time.monotonic() + (5.0 if pattern else 0.5)
                    while time.monotonic() < deadline:
                        if pattern:
                            got = stream_box[0].getvalue()
                            m = re.search(pattern, got)
                            if m and got[m.end():].count("\x1b[1;1H") >= count:
                                break
                        time.sleep(0.05)
                    return text
                return step

            out, error, stopped = chat_in(FakeTTY(), (120, 40), [wait_then("hello Bob"), "/q"])
            region = re.search(r"\x1b\[([0-9]+);40r", out)
            redraws = [r for r in re.findall(r"\x1b7(?:(?!\x1b8).)*\x1b8", out, re.S) if "\x1b[1;1H" in r]
            check(f"chat in a 120x40 terminal pins a header and scrolls below it ({error})",
                  error is None and region is not None and int(region.group(1)) >= 17)
            check(f"the header coin keeps spinning while you type ({len(redraws)} redraws)",
                  len(redraws) >= 3 and len({visible(r) for r in redraws}) >= 2
                  and all(COIN in visible(r) or "|" in visible(r) for r in redraws))
            check("the header shows AETHERNODE on its own lines, never beside the coin",
                  all(any(row in visible(r) for row in head_rows) for r in redraws)
                  and not any(row in visible(ln) and ("@@" in visible(ln) or "::" in visible(ln))
                              for r in redraws for ln in re.split(r"\x1b\[[0-9]+;1H", r) for row in head_rows))
            check("with the header, the help is in the header, not printed again below it",
                  "Type a message and press Enter. Empty line: refresh." not in visible(out))
            check("the header credits BARACK OS in green and shows the bitcoin line",
                  any(any(gr in r for gr in banner.GREENS) and "coded by BARACK OS" in visible(r) for r in redraws)
                  and any(honest in visible(r) for r in redraws))
            check("your messages show under your name", "Barack > hello Bob" in visible(out))
            check("your name never leaves the machine (not in any published payload)",
                  store2 and "Barack" not in json.dumps(store2))
            check("after /q the scroll region is reset and the header thread is stopped",
                  out.rfind("\x1b[r") > out.rfind("\x1b8") and stopped)

            try:
                import pyte
            except ImportError:
                pyte = None
            if pyte is None:
                print("  SKIP  real terminal rendering (pyte not installed)")
            else:
                screen = pyte.Screen(120, 40)
                screen.set_mode(pyte.modes.LNM)
                pyte.Stream(screen).feed(out[:out.rfind("\x1b[r")])
                rows = screen.display
                top = int(region.group(1)) - 1 if region else 17
                # the coin may be caught edge-on ('|') when the output is cut
                check("rendered: title, coin and green credit stay at the top of the screen",
                      any(head_rows[0] in r for r in rows[:top]) and any(COIN in r or "|" in r for r in rows[:top])
                      and any("coded by BARACK OS" in r for r in rows[:top]))
                check("rendered: messages appear below the header, never over it",
                      any("Barack > hello Bob" in r for r in rows[top:]) and not any("Barack >" in r for r in rows[:top]))

            sizes = iter([(120, 40)] * 4)

            def shrinking():
                return os.terminal_size(next(sizes, (110, 36)))
            resize_tty = FakeTTY()
            out, error, stopped = chat_in(resize_tty, None,
                                          [wait_then("after resize", [resize_tty], r"\x1b\[[0-9]+;36r", 3), "/q"],
                                          size_fn=shrinking)
            new_region = re.search(r"\x1b\[([0-9]+);36r", out)
            after = [r for r in re.findall(r"\x1b7(?:(?!\x1b8).)*\x1b8", out[new_region.end():], re.S)
                     if "\x1b[1;1H" in r] if new_region else []
            check(f"a resize re-pins the header at the new size and the coin keeps spinning ({len(after)} redraws)",
                  error is None and new_region is not None and len(after) >= 2 and stopped)

            out, error, stopped = chat_in(FakeTTY(), (120, 20), ["hello again", "/q"])
            check(f"a 20-row terminal: no pinned header, the chat still works ({error})",
                  error is None and not re.search(r"\x1b\[[0-9]+;[0-9]+r", out) and "Barack > hello again" in visible(out))
        finally:
            client._KEY_DIR, banner.terminal_size = original_key_dir, original_size
            shutil.rmtree(banner_home, ignore_errors=True)

        code, out, error = run_cli(client.cmd_send, sender_priv, fake_onion, client.my_address(recipient_priv), "x",
                                   http_post=lambda url, body: {"status": "ok", "id": 1})
        check("send stays plain for scripts (no banner)", "coded by" not in out and COIN not in out)

    # ─── 22. Your name travels encrypted to the people you write to ──────
    # The sender's chosen name rides inside the encrypted text, so the
    # relay never sees it; the reader revalidates it and never lets it hide
    # who really signed the message.
    print("\n[22] Display name inside the encrypted message")
    has_names = all(hasattr(client, n) for n in ("wrap_text", "unwrap_text", "load_peer_name"))
    check("display-name API exists (wrap_text, unwrap_text, load_peer_name)", has_names)
    if has_names:
        check("round trip: text and name come back", client.unwrap_text(client.wrap_text("salut\nça va ?", "Jean"))
              == ("salut\nça va ?", "Jean"))
        check("no name: the text is sent exactly as before", client.wrap_text("hello", None) == "hello")
        check("an old message without envelope reads as plain text", client.unwrap_text("hello") == ("hello", None))
        tricky = '{"aether":"msg-v2","from":"Jean"'
        check("a broken envelope is shown as typed, with no name", client.unwrap_text(tricky) == (tricky, None))
        check("a text that is itself JSON survives the round trip",
              client.unwrap_text(client.wrap_text('{"a": 1}', "Jean")) == ('{"a": 1}', "Jean"))
        for bad in ("", "   ", "x" * 33, "Je\x1b[2Jan", "Je‮an", "Je\nan", 42, None):
            env = json.dumps({"aether": "msg-v2", "from": bad, "text": "hi"})
            check(f"a hostile name {bad!r} is dropped, the text kept", client.unwrap_text(env) == ("hi", None))
        env = json.dumps({"aether": "msg-v2", "from": "Jean", "text": 7})
        check("an envelope whose text is not a string is shown raw", client.unwrap_text(env) == (env, None))

        usable = client.PAD_BUCKETS[-1] - 4
        bob_address_n = client.my_address(recipient_priv)
        client.build_message_payload(sender_priv, bob_address_n, "a" * usable)
        try:
            client.build_message_payload(sender_priv, bob_address_n, "a" * usable, sender_name="Jean")
            too_big = None
        except ValueError as exc:
            too_big = str(exc)
        check(f"the size limit still holds once the name is added ({too_big and too_big[:40]})",
              too_big is not None and "padding bucket" in too_big)

        names_home = Path(tempfile_mod.mkdtemp(prefix="aether-names-"))
        original_key_dir = client._KEY_DIR
        client._KEY_DIR = names_home
        alice_priv, bob_priv, carol_priv = sender_priv, recipient_priv, attacker_priv
        alice_address = client.my_address(alice_priv)
        try:
            run_cli(client.cmd_add, alice_priv, "bob", client.my_address(bob_priv), False)
            run_cli(client.cmd_add, alice_priv, "carol", client.my_address(carol_priv), False)
            run_cli(client.cmd_set_relay, fake_onion)
            config = json.loads((names_home / "config.json").read_text(encoding="utf-8"))
            config["name"] = "Jean"
            (names_home / "config.json").write_text(json.dumps(config), encoding="utf-8")
            store = []

            def relay_post(url, body):
                if url.endswith("/publish"):
                    store.append(body)
                    return {"status": "ok", "id": len(store)}
                if url.endswith("/fetch"):
                    wanted = set(body["ids"])
                    return {"messages": [m for m in store if m.get("recipient_id") in wanted]}
                raise AssertionError(url)

            def relay_get(url):
                return {"max_ttl_seconds": default_max_ttl}

            store.append(build_signed_payload(bob_priv, alice_address, client.wrap_text("salut Jean", "Marie")))
            store.append(build_signed_payload(carol_priv, alice_address, client.wrap_text("je suis Marie", "Marie")))
            stranger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            store.append(build_signed_payload(stranger, alice_address, client.wrap_text("c'est Marie", "Marie")))

            def lines(*steps):
                it = iter(steps)
                return lambda prompt="": next(it)

            chat = functools.partial(client.cmd_chat, input_fn=lines("bonjour Marie", "/q"), poll_seconds=3600)
            code, out, error = run_cli(chat, alice_priv, "bob", None, http_get=relay_get, http_post=relay_post)
            out = strip_own_codes(out)
            check(f"chat shows the contact under the name they chose ({error or code})",
                  error is None and "Marie > salut Jean" in out and "bob > salut Jean" not in out)
            check("your own lines carry your name", "Jean > bonjour Marie" in out)
            check("a chat without the animated header still prints how to use it",
                  "Type a message and press Enter. Empty line: refresh." in out)
            check("another contact claiming the same name is still announced with its saved name beside it",
                  "1 new message from Marie (carol)" in out and "je suis Marie" not in out)
            mine = [m for m in store if m.get("sender_pubkey") == client.pubkey_to_b64(alice_priv.public_key())]
            opened = sorted(client.unwrap_text(client.decrypt_message(m, bob_priv)) for m in mine)
            check("your name reaches the contact inside the encrypted message "
                  "(the name announcement on opening, then the written message)",
                  opened == [("", "Jean"), ("bonjour Marie", "Jean")])
            check("the relay never sees your name", "Jean" not in json.dumps(mine))
            check("each saved contact's chosen name is kept for its own key, a stranger's never",
                  client.load_peer_name(client.pubkey_to_b64(bob_priv.public_key())) == "Marie"
                  and client.load_peer_name(client.pubkey_to_b64(carol_priv.public_key())) == "Marie"
                  and client.load_peer_name(client.pubkey_to_b64(stranger.public_key())) is None)

            chat = functools.partial(client.cmd_chat, input_fn=lines("/q"), poll_seconds=3600)
            code, out, error = run_cli(chat, alice_priv, "bob", None, http_get=relay_get, http_post=relay_post)
            check("the next chat opens with the contact's name", "Chat with Marie" in strip_own_codes(out))

            code, out, error = run_cli(client.cmd_contacts, alice_priv)
            check("contacts shows the saved name and the name they chose", "bob (Marie)" in strip_own_codes(out))

            code, out, error = run_cli(client.cmd_fetch, alice_priv, fake_onion, http_get=relay_get, http_post=relay_post)
            out = strip_own_codes(out)
            check("fetch shows a contact's chosen name beside the saved one", "From : Marie (bob)" in out)
            check("fetch never lets a contact pass for another", "From : Marie (carol)" in out)
            check("fetch marks a stranger's claimed name as unverified",
                  "From : Marie (unverified, unknown key " in out)
            check("fetch shows the text, never the envelope",
                  "Content : salut Jean" in out and '"aether"' not in out)

            store[:] = [build_signed_payload(bob_priv, alice_address,
                                             json.dumps({"aether": "msg-v2", "from": "Ma\x1b[2Jrie", "text": "hi"}))]
            chat = functools.partial(client.cmd_chat, input_fn=lines("/q"), poll_seconds=3600)
            code, out, error = run_cli(chat, alice_priv, "bob", None, http_get=relay_get, http_post=relay_post)
            out = strip_own_codes(out)
            check("a hostile name falls back to the remembered one, with no raw ESC",
                  "Marie > hi" in out and "\x1b" not in out)
        finally:
            client._KEY_DIR = original_key_dir
            shutil.rmtree(names_home, ignore_errors=True)

    # ─── 23. Motion everywhere, on a real terminal only ──────────────────
    # send, fetch, chat, register, add and contacts animate on a terminal
    # (spinners, cards, typing, a decoded address, a table drawn row by
    # row). Anywhere else the output is the plain text it always was.
    print("\n[23] Animated commands")
    has_motion = all(hasattr(banner, n) for n in ("Spinner", "celebrate", "reveal", "typewrite", "table", "animated"))
    check("motion API exists (Spinner, celebrate, reveal, typewrite, table, animated)", has_motion)
    if has_motion:
        class Tty(io.StringIO):
            def isatty(self):
                return True

        SPIN = set("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")
        motion_home = Path(tempfile_mod.mkdtemp(prefix="aether-motion-"))
        saved = (client._KEY_DIR, banner.terminal_size, client.show_banner)
        client._KEY_DIR = motion_home
        banner.terminal_size = lambda: os.terminal_size((100, 40))
        client.show_banner = lambda *a, **k: None  # the intro has its own tests in [21]
        alice_priv, bob_priv = sender_priv, recipient_priv
        alice_address, bob_address_m = client.my_address(alice_priv), client.my_address(bob_priv)
        store = []

        def relay_post(url, body):
            if url.endswith("/publish"):
                store.append(body)
                return {"status": "ok", "id": len(store)}
            if url.endswith("/fetch"):
                wanted = set(body["ids"])
                return {"messages": [m for m in store if m.get("recipient_id") in wanted]}
            raise AssertionError(url)

        def relay_get(url):
            return {"max_ttl_seconds": default_max_ttl}

        def run_tty(fn, *args, stream=None, env=None):
            stream = stream if stream is not None else Tty()
            keep = {k: os.environ.pop(k, None) for k in ("NO_COLOR", "AETHER_NO_ANIMATION")}
            os.environ.update(env or {})
            original_get, original_post = client._http_get, client._http_post
            client._http_get, client._http_post = relay_get, relay_post
            code, error, t0 = 0, None, time.monotonic()
            try:
                with contextlib.redirect_stdout(stream):
                    fn(*args)
            except SystemExit as exc:
                code = exc.code
            except Exception as exc:  # noqa: BLE001 -- reported as a failed check
                error = f"{type(exc).__name__}: {exc}"
            finally:
                client._http_get, client._http_post = original_get, original_post
                for k in ("NO_COLOR", "AETHER_NO_ANIMATION"):
                    os.environ.pop(k, None)
                    if keep[k] is not None:
                        os.environ[k] = keep[k]
            return stream.getvalue(), code, error, time.monotonic() - t0

        def screen(raw, cols=100, rows=60):
            try:
                import pyte
            except ImportError:
                return None
            sc = pyte.Screen(cols, rows)
            sc.set_mode(pyte.modes.LNM)
            pyte.Stream(sc).feed(raw)
            return "\n".join(r.rstrip() for r in sc.display)

        try:
            config_path = motion_home / "config.json"
            config_path.write_text(json.dumps({"name": "Jean", "relay": fake_onion}), encoding="utf-8")

            # ── send ──
            out, code, error, took = run_tty(client.cmd_send, alice_priv, fake_onion, bob_address_m, "hello")
            check(f"send on a terminal: spinners, three ticks, a celebrated delivery ({error or code}, {took:.2f}s)",
                  error is None and code in (0, None) and SPIN & set(out) and out.count("✓") >= 4
                  and "\r" in out and "Message delivered" in out and took < 2.0)
            for label, stream_, env_ in (("not a terminal", io.StringIO(), {}),
                                         ("NO_COLOR", Tty(), {"NO_COLOR": "1"}),
                                         ("AETHER_NO_ANIMATION", Tty(), {"AETHER_NO_ANIMATION": "1"})):
                out, code, error, took = run_tty(client.cmd_send, alice_priv, fake_onion, bob_address_m, "hi",
                                                 stream=stream_, env=env_)
                check(f"send, {label}: the plain steps as before, no spinner",
                      "[1/3] Encrypting  (AES-256-GCM + RSA-OAEP)..." in out and "done" in out
                      and not SPIN & set(out) and "\r" not in out and took < 1.0)
            out, code, error, took = run_tty(client.cmd_send, alice_priv, fake_onion, "aether1:bad", "x")
            check("send with a bad address still fails cleanly on a terminal", code == 1 and "✗" in out)

            # ── add / contacts ──
            out, code, error, took = run_tty(client.cmd_add, alice_priv, "bob", bob_address_m, False)
            check(f"add on a terminal: a spinner, then the saved line with a spark ({error or code})",
                  error is None and SPIN & set(out) and "Contact 'bob' saved" in out and "₿" in out and took < 2.0)
            out, code, error, took = run_tty(client.cmd_add, alice_priv, "carol", client.my_address(attacker_priv),
                                             False, stream=io.StringIO())
            check("add, not a terminal: unchanged", "✓ Contact 'carol' saved" in out and not SPIN & set(out))
            out, code, error, took = run_tty(client.cmd_contacts, alice_priv)
            fp = client.address_fingerprint(bob_address_m)
            check(f"contacts on a terminal: a framed table drawn row by row ({error or code})",
                  error is None and "╭" in out and "┬" in out and "╰" in out and fp in out and "bob" in out
                  and "carol" in out and bob_address_m not in out and took < 2.0)
            rendered = screen(out)
            if rendered is not None:
                check("contacts table renders as aligned rows",
                      any("│ bob" in ln and fp in ln for ln in rendered.split("\n")))
            out, code, error, took = run_tty(client.cmd_contacts, alice_priv, stream=io.StringIO())
            check("contacts, not a terminal: unchanged", "╭" not in out and fp in out)

            # ── fetch ──
            store.append(build_signed_payload(bob_priv, alice_address, client.wrap_text("salut Jean", "Marie")))
            store.append(build_signed_payload(bob_priv, alice_address,
                                              client.wrap_text("evil\x1b]0;pwned\x07 ‮x", "Ma\x1b[2Jrie")))
            out, code, error, took = run_tty(client.cmd_fetch, alice_priv, fake_onion)
            check(f"fetch on a terminal: a spinner while scanning, each message in a card ({error or code})",
                  error is None and SPIN & set(out) and out.count("╭─ Message") == 2 and out.count("╰") >= 2
                  and "salut Jean" in out and took < 3.0)
            check("fetch on a terminal never prints raw control text from the network",
                  "\x1b]0;" not in out and "\x07" not in out and "‮" not in out and "\x1b[2Jrie" not in out)
            rendered = screen(out)
            if rendered is not None:
                check("fetch card renders: title, sender, content on their own lines",
                      "╭─ Message 1" in rendered and "From : Marie (bob)" in rendered
                      and "Content : salut Jean" in rendered)
            out, code, error, took = run_tty(client.cmd_fetch, alice_priv, fake_onion, stream=io.StringIO())
            check("fetch, not a terminal: unchanged", "Message 1" in out and "╭" not in out and not SPIN & set(out))

            # ── register ──
            out, code, error, took = run_tty(client.cmd_register, alice_priv)
            check(f"register on a terminal decodes the address in place, then shows it whole ({error or code})",
                  error is None and out.count("\x1b8") >= 8 and alice_address in out
                  and client.address_fingerprint(alice_address) in out and took < 2.0)
            rendered = screen(out, rows=80)
            if rendered is not None:
                check("the decoded address ends intact on screen",
                      alice_address in rendered.replace("\n", ""))
            out, code, error, took = run_tty(client.cmd_register, alice_priv, stream=io.StringIO())
            check("register, not a terminal: the address once, no decoding", out.count(alice_address) == 1
                  and "\x1b8" not in out)

            # ── chat ──
            store[:] = [build_signed_payload(bob_priv, alice_address, client.wrap_text("salut Jean", "Marie"))]

            def lines(*steps):
                it = iter(steps)
                return lambda prompt="": next(it)

            chat = functools.partial(client.cmd_chat, input_fn=lines("bonjour Marie", "/q"), poll_seconds=3600,
                                     sleep=lambda s: None, header_tick=0.05)
            banner.terminal_size = lambda: os.terminal_size((100, 20))  # too small for the header: plain lines
            out, code, error, took = run_tty(chat, alice_priv, "bob", None)
            check(f"chat on a terminal: the contact's message typed in a bubble ({error or code})",
                  error is None and "▌" in out and "Marie > " in out and "salut Jean" in out)
            check("chat on a terminal: your line right-aligned with a tick, after a spinner",
                  "Jean > bonjour Marie" in out and "▐" in out and SPIN & set(out))
            rendered = screen(out, rows=20)
            if rendered is not None:
                mine = [ln for ln in rendered.split("\n") if "Jean > bonjour Marie" in ln]
                check("your bubble sits on the right of the screen",
                      len(mine) == 1 and mine[0].index("Jean >") > 30)
            class TtyIn(io.StringIO):
                def isatty(self):
                    return True  # e.g. stdin on NUL under Windows claims to be a console

            original_stdin = sys.stdin
            sys.stdin = TtyIn()
            try:
                (motion_home / "seen.json").unlink(missing_ok=True)
                scripted = functools.partial(client.cmd_chat, input_fn=lines("bonjour encore", "/q"),
                                             poll_seconds=3600, sleep=lambda s: None, header_tick=0.05)
                out, code, error, took = run_tty(scripted, alice_priv, "bob", None)
            finally:
                sys.stdin = original_stdin
            check("scripted input never erases screen lines, even when stdin claims a terminal",
                  error is None and "\x1b[J" not in out and not re.search(r"\x1b\[[0-9]+[AF]", out))
            chat = functools.partial(client.cmd_chat, input_fn=lines("/q"), poll_seconds=3600,
                                     sleep=lambda s: None, header_tick=0.05)
            (motion_home / "seen.json").unlink(missing_ok=True)  # [24] covers what was already shown
            out, code, error, took = run_tty(chat, alice_priv, "bob", None, stream=io.StringIO())
            check("chat, not a terminal: unchanged lines", "Marie > salut Jean" in strip_own_codes(out) and "▌" not in out
                  and not SPIN & set(out))
        finally:
            client._KEY_DIR, banner.terminal_size, client.show_banner = saved
            shutil.rmtree(motion_home, ignore_errors=True)

    # ─── 24. The chat shows only new messages; /history shows earlier ones ─
    # What was already shown is remembered locally (hashes of signatures
    # only), so reopening the chat does not replay the relay's 7 days.
    # Nothing is deleted on the relay, so the public key is never revealed.
    print("\n[24] Chat remembers what it already showed")
    seen_home = Path(tempfile_mod.mkdtemp(prefix="aether-seen-"))
    original_key_dir = client._KEY_DIR
    client._KEY_DIR = seen_home
    alice_priv, bob_priv, carol_priv = sender_priv, recipient_priv, attacker_priv
    alice_address = client.my_address(alice_priv)
    try:
        run_cli(client.cmd_add, alice_priv, "bob", client.my_address(bob_priv), False)
        run_cli(client.cmd_add, alice_priv, "carol", client.my_address(carol_priv), False)
        run_cli(client.cmd_set_relay, fake_onion)
        config = json.loads((seen_home / "config.json").read_text(encoding="utf-8"))
        config["name"] = "Jean"
        (seen_home / "config.json").write_text(json.dumps(config), encoding="utf-8")
        store, deletes = [], []

        def relay_post(url, body):
            if url.endswith("/publish"):
                store.append(body)
                return {"status": "ok", "id": len(store)}
            if url.endswith("/fetch"):
                wanted = set(body["ids"])
                return {"messages": [m for m in store if m.get("recipient_id") in wanted]}
            if url.endswith("/delete"):
                deletes.append(body)
                return {"status": "deleted"}
            raise AssertionError(url)

        def relay_get(url):
            return {"max_ttl_seconds": default_max_ttl}

        def chat_with(contact, *steps):
            it = iter(steps)
            fn = functools.partial(client.cmd_chat, input_fn=lambda prompt="": next(it), poll_seconds=3600)
            code, out, error = run_cli(fn, alice_priv, contact, None, http_get=relay_get, http_post=relay_post)
            return strip_own_codes(out), error

        store.append(build_signed_payload(bob_priv, alice_address, client.wrap_text("premier message", "Marie")))
        store.append(build_signed_payload(bob_priv, alice_address, client.wrap_text("second message", "Marie")))
        store.append(build_signed_payload(carol_priv, alice_address, "message de carol"))
        out, error = chat_with("bob", "/q")
        check(f"first chat shows the contact's messages ({error})",
              error is None and "premier message" in out and "second message" in out
              and "earlier message" not in out)
        check("another contact's message is announced, not shown", "1 new message from carol" in out
              and "message de carol" not in out)

        out, error = chat_with("bob", "/q")
        check(f"reopening the chat shows nothing already seen ({error})",
              error is None and "premier message" not in out and "second message" not in out)
        check("it says how many earlier messages are kept aside",
              "2 earlier messages. Type /history to show them." in out)

        out, error = chat_with("bob", "/history", "/q")
        check("/history shows the earlier messages, once each",
              out.count("premier message") == 1 and out.count("second message") == 1 and "earlier messages" in out)

        store.append(build_signed_payload(bob_priv, alice_address, client.wrap_text("tout nouveau", "Marie")))
        out, error = chat_with("bob", "/q")
        check("a message that arrived since is shown, the old ones are not",
              "tout nouveau" in out and "premier message" not in out)

        out, error = chat_with("carol", "/q")
        check("the other contact's message shows in that contact's chat", "message de carol" in out)

        raw = (seen_home / "seen.json").read_text(encoding="utf-8")
        check("seen.json holds no text, raw signature or name",
              all(w not in raw for w in ("premier", "message", "Marie", "Jean"))
              and all(m["signature"] not in raw and m["signature"][:40] not in raw for m in store))
        if os.name == "posix":
            check("seen.json is owner-only", (seen_home / "seen.json").stat().st_mode & 0o777 == 0o600)

        data = json.loads(raw)
        data["seen"]["0" * 32] = "2000-01-01T00:00:00+00:00"
        (seen_home / "seen.json").write_text(json.dumps(data), encoding="utf-8")
        chat_with("bob", "/q")
        check("expired entries are pruned",
              "0" * 32 not in json.loads((seen_home / "seen.json").read_text(encoding="utf-8"))["seen"])

        (seen_home / "seen.json").write_text("{not json", encoding="utf-8")
        out, error = chat_with("bob", "/q")
        check(f"a corrupt seen.json does not break the chat ({error})",
              error is None and "premier message" in out)

        store[:] = []
        out, error = chat_with("bob", "/history", "/q")
        check("/history with nothing earlier says so", "No earlier messages." in out)
        check("the relay is never asked to delete anything", deletes == [])
    finally:
        client._KEY_DIR = original_key_dir
        shutil.rmtree(seen_home, ignore_errors=True)

    # ─── 25. One-file Windows launcher (embedded Tor, first run) ───────────
    # The double-click entry point starts its own hidden Tor, keeps the relay
    # baked into the build, and walks a first-time user from their name to a
    # chat. A fake tor (a tiny Python script) stands in for the real one.
    print("\n[25] One-file launcher (embedded Tor, first run)")
    try:
        import launcher
    except ImportError as exc:
        launcher = None
        check(f"launcher module exists ({exc})", False)
    if launcher is not None:
        import subprocess
        fake_dir = Path(tempfile.mkdtemp(prefix="aether-faketor-"))

        def fake_tor(body):
            script = fake_dir / f"tor_{len(list(fake_dir.iterdir()))}.py"
            script.write_text("import sys, time\n" + body, encoding="utf-8")
            return [sys.executable, "-u", str(script)]

        data_dir = fake_dir / "Jean Paul" / "tor"
        port = launcher.free_port()
        args = launcher.tor_args("tor.exe", port, data_dir)
        check(f"Tor listens on 127.0.0.1 only, on the chosen port {port}, never 9050",
              f"127.0.0.1:{port}" in args and port != 9050
              and not any("0.0.0.0" in a for a in args))
        check("Tor keeps its data in the given folder, even with a space in the path",
              args[args.index("--DataDirectory") + 1] == str(data_dir))
        check("Tor exits on its own if the launcher dies",
              args[args.index("__OwningControllerProcess") + 1] == str(os.getpid()))

        ok_body = ("for p in (5, 45, 100):\n"
                   "    print(f'Dec 14 [notice] Bootstrapped {p}% (x): step', flush=True)\n"
                   "time.sleep(60)\n")
        out = io.StringIO()
        tor = launcher.TorProcess(fake_tor(ok_body), timeout=20, out=out)
        try:
            tor.start()
            check("start returns once Tor reports 100%", tor.process.poll() is None)
            check("progress is shown in French with each step",
                  "Connexion au réseau Tor" in out.getvalue() and "45 %" in out.getvalue()
                  and "100 %" in out.getvalue())
        finally:
            tor.stop()
        check("stop() really ends the Tor process", tor.process.poll() is not None)

        never = fake_tor("print('Dec 14 [notice] Bootstrapped 5% (x): step', flush=True)\ntime.sleep(60)\n")
        tor = launcher.TorProcess(never, timeout=1.5, out=io.StringIO())
        started = time.monotonic()
        try:
            tor.start()
            message = None
        except launcher.TorError as exc:
            message = str(exc)
        check(f"a Tor that never finishes gives the exact message after the delay ({message})",
              message == "Impossible de joindre le réseau Tor. Vérifie ta connexion Internet et relance."
              and time.monotonic() - started < 10)
        check("...and no Tor process is left running", tor.process.poll() is not None)

        tor = launcher.TorProcess(fake_tor("print('[err] could not bind', flush=True)\nsys.exit(1)\n"),
                                  timeout=20, out=io.StringIO())
        try:
            tor.start()
            message = None
        except launcher.TorError as exc:
            message = str(exc)
        check(f"a Tor that stops at once gives a clear message ({message})",
              message == "Tor s'est arrêté avant d'être prêt.")

        tor = launcher.TorProcess(fake_tor(ok_body), timeout=20, out=io.StringIO())
        try:
            with tor:
                raise RuntimeError("boom")
        except RuntimeError:
            pass
        check("Tor is stopped even when the app fails", tor.process.poll() is not None)

        # ── first run, with scripted answers ──
        run_home = Path(tempfile.mkdtemp(prefix="aether-launch-"))
        original_key_dir = client._KEY_DIR
        client._KEY_DIR = run_home
        me, friend = sender_priv, recipient_priv
        friend_code = client.my_address(friend)
        try:
            opened, copied = [], []

            def fake_chat(private_key, name, relay=None, **kw):
                opened.append(name)

            def run_flow(*answers, clipboard=lambda text: (copied.append(text), True)[1]):
                feed = iter(answers)

                def answer(prompt=""):
                    try:
                        return next(feed)
                    except StopIteration:
                        raise EOFError
                out = io.StringIO()
                error = None
                try:
                    with contextlib.redirect_stdout(out):
                        launcher.run(me, input_fn=answer, chat=fake_chat, clipboard=clipboard)
                except Exception as exc:
                    error = f"{type(exc).__name__}: {exc}"
                return strip_own_codes(out.getvalue()), error

            out, error = run_flow("Jean", "pas un code", client.my_address(me), friend_code, "Ami")
            check(f"first run asks the name, then shows my code ({error})",
                  error is None and "Ton code, à envoyer par WhatsApp" in out
                  and client.my_address(me) in out)
            check("my code is copied to the clipboard", copied == [client.my_address(me)]
                  and "Copié" in out)
            check("the fingerprint to compare on the phone is shown",
                  client.address_fingerprint(client.my_address(me)) in out)
            check("an invalid code is refused, then my own code, without closing",
                  "Ce code n'est pas valide" in out
                  and "C'est ton propre code : colle celui de ton ami." in out)
            check("the friend is saved and the chat opens with them",
                  client.load_contacts() == {"Ami": friend_code} and opened == ["Ami"])
            check("the name was saved", client.load_profile_name() == "Jean")

            opened.clear()
            out, error = run_flow()
            check(f"second run with one contact opens the chat at once, no question ({error})",
                  error is None and opened == ["Ami"] and "Colle le code" not in out)

            shutil.rmtree(run_home)
            run_home.mkdir()
            opened.clear()

            def broken_clipboard(text):
                raise OSError("no clipboard")
            out, error = run_flow("Jean", friend_code, "bad name!", "Ami", clipboard=broken_clipboard)
            check(f"a broken clipboard blocks nothing: the code stays on screen ({error})",
                  error is None and client.my_address(me) in out and opened == ["Ami"])
            check("an invalid first name is refused and asked again",
                  "Le prénom doit faire" in out and client.load_contacts() == {"Ami": friend_code})

            # ── relay baked into the build ──
            shutil.rmtree(run_home)
            run_home.mkdir()
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                launcher.ensure_relay(fake_onion)
            check("the baked-in relay is saved on first run", client._saved_relay() == fake_onion)
            other = "http://" + "b" * 56 + ".onion"
            with contextlib.redirect_stdout(out):
                launcher.ensure_relay(other)
            check("a relay already set is not replaced", client._saved_relay() == fake_onion)
        finally:
            client._KEY_DIR = original_key_dir
            shutil.rmtree(run_home, ignore_errors=True)
            shutil.rmtree(fake_dir, ignore_errors=True)

    # ─── 26. A chosen name reaches the contact without waiting for a message ─
    # The name used to travel only inside a written message: change it and,
    # until someone wrote again, the contact kept showing the old one.
    print("\n[26] Name announced on opening the chat")
    homes = {who: Path(tempfile_mod.mkdtemp(prefix=f"aether-name-{who}-")) for who in ("alice", "bob", "carol")}
    original_key_dir = client._KEY_DIR
    alice_priv, bob_priv, carol_priv = sender_priv, recipient_priv, attacker_priv
    keys = {"alice": alice_priv, "bob": bob_priv, "carol": carol_priv}
    bob_pub_b64 = client.pubkey_to_b64(bob_priv.public_key())
    store, relay_down, attempts = [], [False], []

    def name_post(url, body):
        attempts.append(url)
        if relay_down[0]:
            raise ConnectionError("relay unreachable")
        if url.endswith("/publish"):
            store.append(body)
            return {"status": "ok", "id": len(store)}
        if url.endswith("/fetch"):
            wanted = set(body["ids"])
            return {"messages": [m for m in store if m.get("recipient_id") in wanted]}
        raise AssertionError(url)

    def name_get(url):
        if relay_down[0]:
            raise ConnectionError("relay unreachable")
        return {"max_ttl_seconds": default_max_ttl}

    def as_user(who):
        client._KEY_DIR = homes[who]

    def set_name(who, name):
        as_user(who)
        path = homes[who] / "config.json"
        config = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        if name is None:
            config.pop("name", None)
        else:
            config["name"] = name
        path.write_text(json.dumps(config), encoding="utf-8")

    def open_chat(who, contact, *steps):
        as_user(who)
        it = iter(steps or ("/q",))
        fn = functools.partial(client.cmd_chat, input_fn=lambda prompt="": next(it), poll_seconds=3600)
        code, out, error = run_cli(fn, keys[who], contact, None, http_get=name_get, http_post=name_post)
        return strip_own_codes(out), error

    def from_bob():
        return [m for m in store if m.get("sender_pubkey") == bob_pub_b64]

    try:
        for who, contact in (("alice", "bob"), ("bob", "alice"), ("carol", "alice")):
            as_user(who)
            other = {"bob": bob_priv, "alice": alice_priv}[contact]
            run_cli(client.cmd_add, keys[who], contact, client.my_address(other), False)
            run_cli(client.cmd_set_relay, fake_onion)
        set_name("alice", "Jean")
        set_name("bob", "ARSENE")

        out, error = open_chat("bob", "alice")
        check(f"opening the chat announces Bob's name without him writing ({error})",
              error is None and len(from_bob()) == 1)
        as_user("alice")
        alice_view, error = open_chat("alice", "bob")
        as_user("alice")
        check(f"Alice now knows Bob as ARSENE ({error})", client.load_peer_name(bob_pub_b64) == "ARSENE")
        check("the announcement shows no empty bubble and is not an earlier message",
              "ARSENE >" not in alice_view and "earlier message" not in alice_view)

        open_chat("bob", "alice")
        check("reopening without a change sends nothing more", len(from_bob()) == 1)

        set_name("bob", "Arsène")
        open_chat("bob", "alice")
        check("a new name is announced again", len(from_bob()) == 2)
        alice_view, error = open_chat("alice", "bob", "/history", "/q")
        as_user("alice")
        check("the new name replaces the old one", client.load_peer_name(bob_pub_b64) == "Arsène")
        check("announcements never show in /history", "No earlier messages." in alice_view
              and "Type /history to show them" not in alice_view)

        as_user("alice")
        code, out, error = run_cli(client.cmd_fetch, alice_priv, fake_onion, http_get=name_get, http_post=name_post)
        out = strip_own_codes(out)
        check(f"fetch shows an announcement as a name, not an empty content ({error})",
              error is None and "~ Name: Arsène" in out and "Content :" not in out)

        set_name("bob", "Zed")
        relay_down[0] = True
        tried = len(attempts)
        started = time.monotonic()
        out, error = open_chat("bob", "alice")
        relay_down[0] = False
        as_user("bob")
        announced = json.loads((homes["bob"] / "config.json").read_text(encoding="utf-8")).get("announced_names", {})
        announced = {k: (v.get("name") if isinstance(v, dict) else v) for k, v in announced.items()}
        check(f"a relay down does not stop the chat ({error})",
              error is None and len(from_bob()) == 2 and "Zed" not in announced.values())
        check("when the first refresh fails, no announcement is even tried (no second wait)",
              [u for u in attempts[tried:] if u.endswith("/publish")] == [])
        open_chat("bob", "alice")
        check("the announcement goes out at the next opening", len(from_bob()) == 3)

        set_name("carol", None)
        before = len(store)
        open_chat("carol", "alice")
        check("without a chosen name nothing is announced", len(store) == before)

        store.append(build_signed_payload(bob_priv, client.my_address(alice_priv),
                                          client.wrap_text("", "\x1b[2Jevil")))
        open_chat("alice", "bob")
        as_user("alice")
        check("an announcement with an invalid name is ignored",
              client.load_peer_name(bob_pub_b64) == "Zed")

        # ── other contacts' messages, seen from another chat ──
        as_user("alice")
        run_cli(client.cmd_add, alice_priv, "carol", client.my_address(carol_priv), False)
        out, error = open_chat("alice", "carol")
        check(f"another contact's name announcement is not shown as a new message ({error})",
              error is None and "new message" not in out)
        store.append(build_signed_payload(bob_priv, client.my_address(alice_priv), client.wrap_text("lis-moi", "Zed")))
        out, error = open_chat("alice", "carol")
        check("an unread message from another contact shows the name they chose, then the saved name",
              "1 new message from Zed (bob)" in out and "python client.py chat bob" in out)
        open_chat("alice", "bob")
        out, error = open_chat("alice", "carol")
        check("once read in its own chat, it is never announced again elsewhere", "new message" not in out)

        # ── an announcement that may have expired on the relay is sent again ──
        as_user("bob")
        path = homes["bob"] / "config.json"
        config = json.loads(path.read_text(encoding="utf-8"))
        config["announced_names"] = {k: {"name": "Zed", "at": "2000-01-01T00:00:00+00:00"}
                                     for k in config.get("announced_names", {})}
        path.write_text(json.dumps(config), encoding="utf-8")
        before = len(from_bob())
        open_chat("bob", "alice")
        check("an announcement older than a message's lifetime is sent again", len(from_bob()) == before + 1)
        open_chat("bob", "alice")
        check("...and only once", len(from_bob()) == before + 1)
    finally:
        client._KEY_DIR = original_key_dir
        for home in homes.values():
            shutil.rmtree(home, ignore_errors=True)

    # ─── 27. Images and files in the chat ───────────────────────────────────
    # A file travels as ordinary encrypted, signed messages of one padding
    # size, so the relay sees neither a file nor its name. Up to 1 MB.
    print("\n[27] Images and files in the chat")
    homes = {who: Path(tempfile_mod.mkdtemp(prefix=f"aether-files-{who}-")) for who in ("alice", "bob", "carol")}
    original_key_dir = client._KEY_DIR
    original_downloads = os.environ.get("AETHER_DOWNLOADS")
    original_retry = getattr(client, "_FILE_RETRY_SECONDS", None)
    keys = {"alice": sender_priv, "bob": recipient_priv, "carol": attacker_priv}
    pub = {who: client.pubkey_to_b64(k.public_key()) for who, k in keys.items()}
    store, refusals = [], []

    def file_post(url, body):
        if url.endswith("/publish"):
            if refusals:
                raise ConnectionError(refusals.pop(0))
            store.append(body)
            return {"status": "ok", "id": len(store)}
        if url.endswith("/fetch"):
            wanted = set(body["ids"])
            return {"messages": [m for m in store if m.get("recipient_id") in wanted]}
        raise AssertionError(url)

    def file_get(url):
        return {"max_ttl_seconds": default_max_ttl}

    def as_user(who):
        client._KEY_DIR = homes[who]
        os.environ["AETHER_DOWNLOADS"] = str(homes[who] / "Downloads")

    def chat_as(who, contact, *steps):
        as_user(who)
        it = iter(steps + ("/q",))
        fn = functools.partial(client.cmd_chat, input_fn=lambda prompt="": next(it), poll_seconds=3600)
        code, out, error = run_cli(fn, keys[who], contact, None, http_get=file_get, http_post=file_post)
        as_user(who)
        return out, error

    def downloads(who):
        folder = homes[who] / "Downloads"
        return sorted(p.name for p in folder.iterdir()) if folder.exists() else []

    def sent_by(who):
        return [m for m in store if m.get("sender_pubkey") == pub[who]]

    try:
        if not hasattr(client, "build_file_payloads"):
            check("client.build_file_payloads exists (files in the chat)", False)
            raise RuntimeError("skip")
        client._FILE_RETRY_SECONDS = 0
        for who, contact in (("alice", "bob"), ("bob", "alice"), ("carol", "alice")):
            as_user(who)
            other = {"bob": recipient_priv, "alice": sender_priv}[contact]
            run_cli(client.cmd_add, keys[who], contact, client.my_address(other), False)
            run_cli(client.cmd_set_relay, fake_onion)
            (homes[who] / "config.json").write_text(json.dumps(
                {**json.loads((homes[who] / "config.json").read_text(encoding="utf-8")),
                 "name": {"alice": "Barack", "bob": "Abdel", "carol": "Zed"}[who]}), encoding="utf-8")
        src = homes["alice"] / "mes photos"
        src.mkdir()
        photo = src / "photo de Garoua.jpg"
        photo_bytes = os.urandom(client.MAX_FILE_BYTES)
        photo.write_bytes(photo_bytes)

        # ── nominal: exactly 1 MB, dropped into the window (quoted path) ──
        chat_as("alice", "bob")  # her name announcement goes out on opening
        already = len(sent_by("alice"))
        out, error = chat_as("alice", "bob", f'/file "{photo}"')
        parts = sent_by("alice")[already:]
        expected_parts = -(-client.MAX_FILE_BYTES // client.FILE_CHUNK_BYTES)
        check(f"a 1 MB file leaves as {expected_parts} messages ({len(parts)}, {error})",
              error is None and len(parts) == expected_parts)
        check("every part has the same size on the relay, so it cannot tell a file from a message",
              len({len(m["ciphertext"]) for m in parts}) == 1)
        check("the relay never sees the file name", all("Garoua" not in json.dumps(m) for m in parts))
        check("the sender sees it was sent", "📎 photo de Garoua.jpg (1024 KB) sent" in out)
        out, error = chat_as("bob", "alice")
        saved = homes["bob"] / "Downloads" / "photo de Garoua.jpg"
        check(f"the contact gets it in Downloads/AetherNode, identical byte for byte ({error})",
              saved.exists() and saved.read_bytes() == photo_bytes)
        check("the chat says where it was saved", f"📎 photo de Garoua.jpg (1024 KB) saved to {saved}" in out)
        check("no part is left waiting once the file is complete",
              not any((homes["bob"] / "incoming").rglob("*.part")))
        out, error = chat_as("bob", "alice", "/history")
        check("reopening the chat does not save it twice", downloads("bob") == ["photo de Garoua.jpg"])
        check("/history shows the file", "📎 photo de Garoua.jpg" in out)

        # ── parts out of order, over two refreshes ──
        as_user("alice")
        data = os.urandom(client.FILE_CHUNK_BYTES * 2 + 10)
        payloads = client.build_file_payloads(sender_priv, client.my_address(recipient_priv), data, "notes.pdf", "Barack")
        store.extend(reversed(payloads[1:]))
        out, error = chat_as("bob", "alice")
        check("an incomplete file is not saved and shows nothing yet",
              "notes.pdf" not in downloads("bob") and "notes.pdf" not in out)
        store.append(payloads[0])
        out, error = chat_as("bob", "alice")
        check("once the missing part arrives, the file is saved whole",
              (homes["bob"] / "Downloads" / "notes.pdf").read_bytes() == data)

        as_user("bob")
        code, out, error = run_cli(client.cmd_fetch, recipient_priv, fake_onion, http_get=file_get, http_post=file_post)
        check(f"fetch shows a file part as such, never as a name ({error})",
              "📎 File notes.pdf, part 1 of 3 (open the chat to save it)" in out and "~ Name: Barack" not in out.split("notes.pdf")[0][-200:])

        # ── refusals, with their exact messages ──
        before = len(store)
        big = src / "video.mp4"
        big.write_bytes(b"\0" * (client.MAX_FILE_BYTES + 1))
        out, _ = chat_as("alice", "bob", f"/file {big}")
        check("a file over 1 MB is refused", "video.mp4 is too large: 1025 KB, the limit is 1024 KB." in out)
        out, _ = chat_as("alice", "bob", f"/file {src / 'absent.png'}")
        check("a missing file is refused", f"No file at {src / 'absent.png'}." in out)
        out, _ = chat_as("alice", "bob", f"/file {src}")
        check("a folder is refused", f"{src} is a folder, not a file." in out)
        (src / "vide.txt").write_bytes(b"")
        out, _ = chat_as("alice", "bob", f"/file {src / 'vide.txt'}")
        check("an empty file is refused", "vide.txt is empty." in out)
        check("nothing at all was sent for any refused file", len(store) == before)

        # ── a sender whose data does not match the fingerprint it announced ──
        as_user("alice")
        good = client.build_file_payloads(sender_priv, client.my_address(recipient_priv), b"A" * 50000, "contrat.txt", "Barack")
        envelope = json.loads(client.decrypt_message(good[1], recipient_priv))
        envelope["file"]["data"] = base64.b64encode(b"B" * 5000).decode()
        bob_der, bob_secret = client.parse_address(client.my_address(recipient_priv))
        enc = client.encrypt_message(json.dumps(envelope), recipient_priv.public_key())
        lying = client._signed_payload(sender_priv, bob_der, bob_secret, enc, 3600)
        store.extend([good[0], lying])
        out, _ = chat_as("bob", "alice")
        check("a file whose content does not match its fingerprint is not saved",
              "contrat.txt" not in downloads("bob") and "contrat.txt from Barack was damaged on the way and was not saved." in out)

        # ── file names ──
        cases = {"../../x": "x", "CON.txt": "_CON.txt", "a\x07b.jpg": "ab.jpg", "": "file",
                 "C:\\Windows\\evil.exe": "evil.exe.blocked", "run.BAT": "run.BAT.blocked", " .hidden. ": "hidden"}
        for raw, want in cases.items():
            got = client.safe_filename(raw)
            check(f"file name {raw!r} is saved as {want!r} ({got!r})", got == want)
        long_name = client.safe_filename("x" * 300 + ".jpg")
        check("a very long name is cut but keeps its extension", len(long_name) <= 100 and long_name.endswith(".jpg"))
        tool = src / "outil.exe"
        tool.write_bytes(b"MZ" + b"\0" * 100)
        doc = src / "doc.txt"
        doc.write_bytes(b"un")
        chat_as("alice", "bob", f"/file {tool}", f"/file {doc}")
        doc.write_bytes(b"deux")
        chat_as("alice", "bob", f"/file {doc}")
        chat_as("bob", "alice")
        got = downloads("bob")
        check(f"a received program cannot be run by a double-click ({got})",
              "outil.exe.blocked" in got and "outil.exe" not in got)
        check("a name already taken is never overwritten",
              (homes["bob"] / "Downloads" / "doc.txt").read_bytes() == b"un"
              and (homes["bob"] / "Downloads" / "doc (2).txt").read_bytes() == b"deux")

        # ── the relay says "too fast" ──
        small = src / "carte.png"
        small.write_bytes(os.urandom(100))
        before = len(store)
        refusals.extend(['HTTP 429: {"error": "rate limit exceeded"}'] * 2)
        out, _ = chat_as("alice", "bob", f"/file {small}")
        check("after two 'too fast' answers the part is sent again and goes through",
              len(store) == before + 1 and "📎 carte.png (100 B) sent" in out)
        refusals.extend(['HTTP 429: {"error": "rate limit exceeded"}'] * 5)
        out, _ = chat_as("alice", "bob", f"/file {small}")
        check("after five 'too fast' answers in a row it stops with a clear message",
              len(store) == before + 1 and "carte.png not sent: the relay kept refusing (too many messages); try again in a minute." in out)
        refusals.clear()
        refusals.append('HTTP 429: {"error": "recipient storage quota exceeded"}')
        out, _ = chat_as("alice", "bob", f"/file {small}")
        check("a full inbox on the relay stops at once with its own message",
              "carte.png not sent: the relay's daily limit for this contact is reached." in out and not refusals)

        # ── older clients, strangers, and the waiting room ──
        plain = client.decrypt_message(payloads[0], recipient_priv)
        text, claimed = client.unwrap_text(plain)
        check("an older client sees a file part as a silent name announcement",
              client.is_name_announcement(text, claimed))
        carol_file = src / "piege.jpg"
        carol_file.write_bytes(b"x" * 10)
        as_user("carol")
        store.extend(client.build_file_payloads(attacker_priv, client.my_address(sender_priv), b"x" * 10, "piege.jpg", "Zed"))
        out, _ = chat_as("alice", "bob")
        check("a file from someone who is not this chat's contact is never saved", downloads("alice") == [])
        as_user("alice")
        for i in range(5):
            p = client.build_file_payloads(sender_priv, client.my_address(recipient_priv),
                                           os.urandom(client.FILE_CHUNK_BYTES + 1), f"part{i}.bin", "Barack")
            store.append(p[0])
        chat_as("bob", "alice")
        waiting = [d for d in (homes["bob"] / "incoming").rglob("*") if d.is_dir() and any(d.glob("*.part"))]
        check(f"at most 3 unfinished files wait per contact ({len(waiting)})", len(waiting) == 3)
    except RuntimeError:
        pass
    finally:
        client._KEY_DIR = original_key_dir
        if original_downloads is None:
            os.environ.pop("AETHER_DOWNLOADS", None)
        else:
            os.environ["AETHER_DOWNLOADS"] = original_downloads
        if original_retry is not None:
            client._FILE_RETRY_SECONDS = original_retry
        for home in homes.values():
            shutil.rmtree(home, ignore_errors=True)

    # ─── Summary ──────────────────────────────────────────────────────────
    print(f"\n{'=' * 60}")
    if FAILURES:
        print(f"FAILED: {len(FAILURES)} check(s) failed:")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
