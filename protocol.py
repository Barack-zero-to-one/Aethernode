"""
AetherNode Protocol Constants

Shared between client.py and relay.py so the two can never silently drift
out of sync. Deliberately pure standard library — relay.py must not gain a
dependency on client-only libraries (PySocks) by importing this module.
"""

import base64
import binascii
import hashlib
import hmac
import os
from datetime import datetime, timezone

# Every plaintext is padded to one of these sizes before AES-256-GCM
# encryption, so ciphertext length alone can't be used to infer message
# content or type. See client.py's pad_plaintext/unpad_plaintext.
PAD_BUCKETS = (4 * 1024, 16 * 1024, 64 * 1024)  # 4 KB / 16 KB / 64 KB

# Worst-case size of a published JSON payload, derived from the largest
# padding bucket: padded plaintext -> AES-GCM ciphertext+tag (+16 bytes) ->
# base64 (4 chars per 3 bytes) plus the other signed fields (sender_pubkey,
# encrypted_key, signature, recipient_id, timestamp, JSON punctuation),
# measured at roughly 1.3 KB. relay.py derives its POST body-size cap from
# this value directly, instead of a hand-copied constant, so the two files
# can never fall out of sync with each other.
_LARGEST_CIPHERTEXT_BYTES = PAD_BUCKETS[-1] + 16  # + AES-GCM authentication tag
_LARGEST_CIPHERTEXT_B64_BYTES = 4 * ((_LARGEST_CIPHERTEXT_BYTES + 2) // 3)
_JSON_FIELD_OVERHEAD_BYTES = 1_320
MAX_PUBLISH_BODY_BYTES = _LARGEST_CIPHERTEXT_B64_BYTES + _JSON_FIELD_OVERHEAD_BYTES


def decode_canonical_b64(value) -> bytes:
    """
    Decode `value` only if it is the one canonical standard-base64 spelling
    of its bytes (exactly what base64.b64encode produces). 'signature' is
    excluded from the signed form but used verbatim for dedup and deletion,
    so a lenient decode would let anyone re-spell a signature (stray
    characters, extra padding, non-zero padding bits) and have the relay
    treat a deleted or already-stored message as new. Raises ValueError.
    """
    if not isinstance(value, str):
        raise ValueError("base64 value must be a string")
    try:
        raw = base64.b64decode(value, validate=True)
    except binascii.Error as exc:
        raise ValueError(f"invalid base64: {exc}") from exc
    if base64.b64encode(raw).decode() != value:
        raise ValueError("non-canonical base64 encoding")
    return raw

def write_private_file(path, data: bytes) -> None:
    """
    Write `data` to `path` so the file is owner-only (0600) from the moment
    it holds any byte: created with mode 0600 instead of the umask default,
    and an already existing file (possibly 0644) is narrowed with fchmod
    BEFORE being truncated and rewritten. Shared by client.py and gossip.py,
    which must not import each other. POSIX modes do not exist on Windows,
    where the mode argument is ignored.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        if hasattr(os, "fchmod"):
            os.fchmod(fh.fileno(), 0o600)
        fh.truncate(0)
        fh.write(data)


# ─── Secret Inbox Addresses (rotating, unaddressable by strangers) ───────────
# The relay indexes and serves messages by recipient_id. It used to be
# HMAC(pubkey, day): a public key is public, so any stranger could compute
# anyone's inbox id and fill its storage quota. The id is now keyed on an
# inbox secret that only the recipient and the contacts they gave their
# address to know (exchanged in person, e.g. by QR):
#
#   day_key      = HMAC(inbox_secret, "aether-inbox-day:" + UTC day)
#   recipient_id = HMAC(day_key, recipient pubkey DER)
#
# Still rotating daily, so passive database observers can only cluster one
# day of traffic. A delete request reveals one day_key (never the secret)
# and must also be signed by the recipient's key, so the relay can check
# recipient_id == HMAC(day_key, signer pubkey) without a day search.
# Honest limits: a relay operator still sees the ids stored in its own
# database and can target those days; a contact who leaks the address
# re-opens the inbox to strangers until the address is rotated. Shared here
# because client.py and gossip.py must never import each other.

ADDRESS_PREFIX = "aether1:"
INBOX_SECRET_BYTES = 32


def inbox_day_key(inbox_secret: bytes, day: str) -> bytes:
    """Per-day key for an inbox; revealing it exposes only that day's id."""
    return hmac.new(inbox_secret, b"aether-inbox-day:" + day.encode(), hashlib.sha256).digest()


def inbox_recipient_id(day_key: bytes, pubkey_der: bytes) -> str:
    """64 hex chars, same shape as before, so no length bound changes."""
    return hmac.new(day_key, pubkey_der, hashlib.sha256).hexdigest()


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64url(text: str) -> bytes:
    if not text or any(c not in _B64URL_ALPHABET for c in text):
        raise ValueError("invalid characters")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _b64url(raw) != text:
        raise ValueError("non-canonical encoding")
    return raw


_B64URL_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def format_address(pubkey_der: bytes, inbox_secret: bytes) -> str:
    """The shareable address: aether1:<pubkey b64url>.<inbox secret b64url>."""
    return f"{ADDRESS_PREFIX}{_b64url(pubkey_der)}.{_b64url(inbox_secret)}"


def parse_address(address) -> tuple[bytes, bytes]:
    """Return (pubkey_der, inbox_secret) or raise ValueError with a clear reason."""
    if not isinstance(address, str) or not address.startswith(ADDRESS_PREFIX):
        raise ValueError("A full AetherNode address is required (it starts with "
                         f"'{ADDRESS_PREFIX}'); a public key alone cannot reach an inbox. "
                         "Ask your contact to share their address in person, e.g. by QR.")
    parts = address[len(ADDRESS_PREFIX):].split(".")
    if len(parts) != 2:
        raise ValueError("Malformed AetherNode address: expected '<public key>.<inbox secret>'")
    try:
        pubkey_der, inbox_secret = _unb64url(parts[0]), _unb64url(parts[1])
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"Malformed AetherNode address: {exc}") from exc
    if len(inbox_secret) != INBOX_SECRET_BYTES:
        raise ValueError(f"Malformed AetherNode address: inbox secret must be {INBOX_SECRET_BYTES} bytes")
    return pubkey_der, inbox_secret


def day_bucket(dt: datetime) -> str:
    """UTC calendar day, e.g. '2026-07-22' — the rotation unit inbox_day_key
    is keyed on. Synchronized across all users (everyone's addresses change at
    the same UTC boundary) rather than staggered per-user, which avoids
    leaking an individual's own rotation-timing pattern as a side channel."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d")
