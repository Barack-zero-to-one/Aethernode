"""
AetherNode Client — Cryptographic CLI

Identity   : RSA-2048 keypair stored in ~/.aether/ (or $AETHER_HOME)
Encryption : AES-256-GCM (message, padded to a fixed-size bucket) + RSA-OAEP
             (AES key wrap) = hybrid E2E
Signing    : RSA-PSS + SHA-256 over canonical payload
Transport  : Tor v3 .onion hidden services ONLY, over a local SOCKS5 proxy
             (PySocks). Direct IP connections are refused.

Commands:
  register                           — Show your public identity key
  send <relay> <recipient_key> <msg> — Encrypt, sign, and broadcast a message
  fetch <relay>                      — Fetch, verify, and decrypt your inbox
  delete <relay> <target_signature>  — Send a signed deletion request for one message
"""

import argparse
import base64
import contextlib
import getpass
import hashlib
import hmac
import http.client
import json
import os
import re
import shutil
import socket
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import banner
import socks  # PySocks — SOCKS5 client used to route all relay traffic through Tor
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from protocol import (PAD_BUCKETS, day_bucket, decode_canonical_b64, format_address, inbox_day_key,
                      inbox_recipient_id, parse_address, write_private_file)

# Every status line below uses ANSI color codes and a few Unicode symbols
# (checkmarks, crosses). A legacy 8-bit console encoding (cp1252, still the
# DEFAULT on native Windows -- including GitHub Actions' own windows-latest
# runners, confirmed by an actual CI failure, not a theoretical concern)
# cannot represent those symbols at all, and a bare print() crashes with
# UnicodeEncodeError instead of just looking wrong. Reconfiguring at import
# time, not only inside main(), because tests and other code can call this
# module's functions directly without ever going through main().
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass  # reconfigure() unavailable, or this stream doesn't support it — best effort only

# Default lifetime of a sent message before the relay purges it, in seconds
# (7 days). Overridable per-send with --ttl-seconds; the relay independently
# enforces its own --min-ttl/--max-ttl bounds regardless of what a client
# requests.
DEFAULT_TTL_SECONDS = 7 * 24 * 3600

# Fallback lookback bound used by cmd_fetch if a relay's /health response
# doesn't include max_ttl_seconds (an older, unupgraded relay) -- matches
# relay.py's own DEFAULT_MAX_TTL_SECONDS so behavior against a current-
# version relay that simply omitted the field for some other reason is
# still correct.
DEFAULT_MAX_TTL_SECONDS_FALLBACK = 30 * 24 * 3600

# Everything a relay returns is untrusted. Bound the work a relay can make
# this client do: the lookback window it can request (one HMAC and one id
# per day) and the size of any response body read into memory.
_MAX_CLIENT_LOOKBACK_SECONDS = 365 * 24 * 3600
_MAX_RESPONSE_BYTES = 256 * 1024 * 1024
_MAX_ERROR_DETAIL_BYTES = 4096

# ─── Untrusted Text Display ───────────────────────────────────────────────────
# Decrypted text and 'timestamp' come from any sender; error details and
# statuses come from the relay. Printed raw, ANSI/C1 control sequences,
# carriage returns or bidi overrides could erase or forge this client's own
# lines (such as the green "Signature verified"). Every network-derived
# value goes through _safe_display before it is printed.
_BIDI_CONTROLS = frozenset("\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
_CONTENT_CONTINUATION = "\n  │ "


def _safe_display(value, multiline: bool = False) -> str:
    """Escape control and bidi characters so they show as visible text.
    With multiline=True, newlines are kept but every continuation line is
    prefixed so it stays visibly inside the message block."""
    out = []
    for ch in str(value):
        if ch == "\t" or (ch == "\n" and multiline):
            out.append(ch)
        elif unicodedata.category(ch) == "Cc" or ch in _BIDI_CONTROLS:
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
        else:
            out.append(ch)
    text = "".join(out)
    return text.replace("\n", _CONTENT_CONTINUATION) if multiline else text


# ─── Terminal Colors (ANSI — no external dependencies) ───────────────────────
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"


# ─── Identity Paths ───────────────────────────────────────────────────────────
# Override with AETHER_HOME env var to test multiple identities on one machine
_KEY_DIR      = Path(os.environ.get("AETHER_HOME", Path.home() / ".aether"))
PRIV_KEY_FILE = _KEY_DIR / "identity.pem"
PUB_KEY_FILE  = _KEY_DIR / "identity.pub"


# ─── Key Management ───────────────────────────────────────────────────────────

def _resolve_passphrase(env_var_name: str | None, *, required: bool = False,
                          confirm: bool = False) -> bytes | None:
    """
    Resolves a passphrase for encrypting/decrypting the identity key file.

    required=False (used at generation time): returns None outright if
    env_var_name is None -- "no --key-passphrase-env given" means the user
    is opting out of encryption entirely, preserving this project's
    original zero-friction default (a CLI tool re-invoked as a fresh
    process on every command has no session/agent to cache a passphrase
    across, so defaulting to *requiring* one on every single invocation
    would be a real usability regression for what has always been a
    low-friction tool -- this stays opt-in, like --delete-after-read and
    the direct gossip transport before it).

    required=True (used when loading a key already on disk that turns out
    to be encrypted): always resolves an actual passphrase regardless of
    what this particular invocation's flags said, since the key's own
    on-disk format is authoritative, not this run's arguments.

    Either way, checks the named environment variable first (so scripted/
    automated use never has to prompt) and falls back to an interactive,
    unechoed getpass() prompt -- a passphrase must never appear in shell
    history or `ps` output, which is why this is an env-var *name* to look
    up, never a literal CLI argument value.
    """
    if not required and env_var_name is None:
        return None
    raw = os.environ.get(env_var_name) if env_var_name else None
    if raw is not None:
        return raw.encode()
    passphrase = getpass.getpass("  Enter your identity key passphrase: ")
    if confirm:
        again = getpass.getpass("  Confirm passphrase: ")
        if passphrase != again:
            print(f"\n  {RED}✗ Passphrases did not match.{RESET}\n")
            sys.exit(1)
    return passphrase.encode()


def _generate_keypair(key_passphrase_env: str | None = None):
    """
    Generate RSA-2048 keypair and persist to KEY_DIR.
    Called automatically on first launch — no manual setup required.
    """
    _KEY_DIR.mkdir(parents=True, exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    passphrase = _resolve_passphrase(key_passphrase_env, confirm=True)
    encryption = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase is not None else serialization.NoEncryption()
    )
    write_private_file(PRIV_KEY_FILE,
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            encryption,
        )
    )
    PUB_KEY_FILE.write_bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    # Restrict private key file permissions on POSIX
    try:
        PRIV_KEY_FILE.chmod(0o600)
    except (AttributeError, NotImplementedError, OSError):
        pass

    if passphrase is None:
        print(f"  {YELLOW}! Private key stored unencrypted on disk. Anyone with filesystem "
              f"access to it has your full identity. Use --key-passphrase-env to protect it "
              f"with a passphrase — see README § Key Storage.{RESET}")
    print(f"  {GREEN}New identity generated.{RESET}  Key stored in {_KEY_DIR}")
    return private_key


def load_or_generate_identity(key_passphrase_env: str | None = None):
    """Load existing keypair or generate one on first launch."""
    if PRIV_KEY_FILE.exists() and PUB_KEY_FILE.exists():
        data = PRIV_KEY_FILE.read_bytes()
        try:
            return serialization.load_pem_private_key(data, password=None)
        except TypeError:
            # "Password was not given but private key is encrypted" -- the
            # on-disk key needs a passphrase regardless of what this
            # invocation's own flags said.
            passphrase = _resolve_passphrase(key_passphrase_env, required=True)
            try:
                return serialization.load_pem_private_key(data, password=passphrase)
            except (ValueError, TypeError) as exc:
                print(f"\n  {RED}✗ Could not decrypt identity key: {exc}{RESET}\n")
                sys.exit(1)
    return _generate_keypair(key_passphrase_env)


def pubkey_to_b64(public_key) -> str:
    """Serialize RSA public key to base64-encoded DER (compact, shareable string)."""
    der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(der).decode()


def b64_to_pubkey(b64: str):
    """Deserialize base64-encoded DER string back to an RSA public key object."""
    return serialization.load_der_public_key(base64.b64decode(b64))


# ─── Padding (Traffic Analysis Resistance) ────────────────────────────────────
# Every plaintext is padded to one of a small set of standardized sizes before
# AES-GCM encryption, so ciphertext length alone can't be used to distinguish
# message types (e.g. a one-byte read receipt vs. a multi-KB document) from
# observed traffic — neither by the relay nor by a network observer.
#
# PAD_BUCKETS lives in protocol.py, shared with relay.py, so the relay's POST
# body-size cap can never silently fall out of sync with this file's padding
# scheme.

_LEN_PREFIX_SIZE = 4  # bytes; big-endian uint32 original-length prefix


def pad_plaintext(plaintext: bytes) -> bytes:
    """
    Pad `plaintext` to the smallest bucket in PAD_BUCKETS that fits a 4-byte
    big-endian length prefix plus the plaintext itself.

    Padding is cryptographically random, not null bytes: the padded buffer is
    encrypted with AES-256-GCM (authenticated encryption), so padding content
    contributes nothing exploitable either way cryptographically — but random
    bytes avoid leaving a recognizable repeated-byte run in the pre-ciphertext
    buffer, which is cheap defense-in-depth against any future code that might
    touch that buffer before encryption (e.g. compression, logging).

    Raises ValueError if `plaintext` doesn't fit even the largest bucket.
    """
    needed = _LEN_PREFIX_SIZE + len(plaintext)
    for bucket in PAD_BUCKETS:
        if needed <= bucket:
            prefix = len(plaintext).to_bytes(_LEN_PREFIX_SIZE, "big")
            return prefix + plaintext + os.urandom(bucket - needed)
    raise ValueError(
        f"Message too large: {len(plaintext)} bytes exceeds the largest "
        f"padding bucket ({PAD_BUCKETS[-1]} bytes, "
        f"~{PAD_BUCKETS[-1] - _LEN_PREFIX_SIZE} usable bytes)."
    )


def unpad_plaintext(padded: bytes) -> bytes:
    """Reverse of pad_plaintext: read the length prefix, return only the original bytes."""
    if len(padded) < _LEN_PREFIX_SIZE:
        raise ValueError("Padded plaintext shorter than the length prefix — corrupt data.")
    orig_len = int.from_bytes(padded[:_LEN_PREFIX_SIZE], "big")
    if orig_len > len(padded) - _LEN_PREFIX_SIZE:
        raise ValueError("Corrupt padding: encoded length exceeds available data.")
    return padded[_LEN_PREFIX_SIZE:_LEN_PREFIX_SIZE + orig_len]


# ─── Hybrid Encryption ────────────────────────────────────────────────────────

def encrypt_message(plaintext: str, recipient_public_key) -> dict:
    """
    Hybrid encryption:
      1. Plaintext is padded to a fixed-size bucket (traffic analysis resistance)
      2. AES-256-GCM encrypts the padded message (handles arbitrary length)
      3. RSA-OAEP encrypts the ephemeral AES key (only recipient can unwrap)

    The AES-GCM auth tag is appended to the ciphertext by the AESGCM primitive,
    so integrity is verified automatically on decrypt.

    Returns dict with base64-encoded: encrypted_key, nonce, ciphertext.
    """
    aes_key = os.urandom(32)   # ephemeral 256-bit key, never reused
    nonce   = os.urandom(12)   # 96-bit GCM nonce (NIST SP 800-38D recommendation)

    aesgcm              = AESGCM(aes_key)
    ciphertext_with_tag = aesgcm.encrypt(nonce, pad_plaintext(plaintext.encode("utf-8")), None)

    encrypted_key = recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    return {
        "encrypted_key": base64.b64encode(encrypted_key).decode(),
        "nonce":         base64.b64encode(nonce).decode(),
        "ciphertext":    base64.b64encode(ciphertext_with_tag).decode(),
    }


def decrypt_message(payload: dict, private_key) -> str:
    """
    Reverse of encrypt_message:
      1. RSA-OAEP unwraps the AES key using the recipient's private key
      2. AES-256-GCM decrypts (auth tag verified automatically — raises if tampered)
      3. Padding is stripped to recover the original plaintext
    """
    encrypted_key       = base64.b64decode(payload["encrypted_key"])
    nonce               = base64.b64decode(payload["nonce"])
    ciphertext_with_tag = base64.b64decode(payload["ciphertext"])

    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    aesgcm = AESGCM(aes_key)
    padded_plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, None)
    return unpad_plaintext(padded_plaintext).decode("utf-8")


# ─── Signing & Verification ───────────────────────────────────────────────────

def sign_payload(payload: dict, private_key) -> str:
    """
    Sign the canonical form of the payload (all fields except 'signature')
    using RSA-PSS with SHA-256.

    Canonical form: JSON with sorted keys and no whitespace — deterministic
    regardless of insertion order or Python dict implementation.
    """
    canonical_bytes = json.dumps(
        payload, sort_keys=True, separators=(',', ':')
    ).encode()

    signature = private_key.sign(
        canonical_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return base64.b64encode(signature).decode()


def verify_payload_signature(payload: dict) -> bool:
    """
    Verify RSA-PSS signature.
    Returns True if the payload is authentic and unmodified, False otherwise.
    """
    try:
        sig_bytes  = decode_canonical_b64(payload["signature"])
        public_key = b64_to_pubkey(payload["sender_pubkey"])
        canonical  = {k: v for k, v in payload.items() if k != "signature"}
        canonical_bytes = json.dumps(
            canonical, sort_keys=True, separators=(',', ':')
        ).encode()

        public_key.verify(
            sig_bytes,
            canonical_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


# ─── Tor Transport (.onion enforcement + SOCKS5) ──────────────────────────────
# AetherNode refuses to talk to anything but a Tor v3 hidden service. Connecting
# directly to a bare IP/hostname would expose real network locations to any
# observer on the link, defeating the protocol's core guarantee.

_ONION_V3_RE = re.compile(r"^[a-z2-7]{56}\.onion$")

DEFAULT_SOCKS_HOST = "127.0.0.1"
DEFAULT_SOCKS_PORT = 9050  # Tor's default SocksPort
_HTTP_TIMEOUT       = 45   # seconds — Tor circuit builds add real latency

SOCKS_HOST = DEFAULT_SOCKS_HOST
SOCKS_PORT = DEFAULT_SOCKS_PORT


def _env_int(name: str, default: int) -> int:
    """
    Parse an integer environment variable, exiting with a clean CLI error on
    a bad value instead of letting a stray/mistyped env var crash argument
    parsing with a raw traceback — even for subcommands like `register` that
    don't use SOCKS/Tor at all.
    """
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        print(f"\n  {RED}{BOLD}✗ Invalid {name}={raw!r} — must be an integer.{RESET}\n")
        sys.exit(1)


def normalize_relay_url(raw: str) -> str:
    """
    Validate that `raw` names a Tor v3 .onion address and return a normalized
    'http://<onion>[:port]' URL.

    This is a client-side guardrail, not a security boundary: it only checks
    the *shape* of a v3 onion address (56 lowercase base32 chars + '.onion'),
    not the embedded ed25519 key/checksum. Tor itself will simply fail to
    resolve/connect to anything malformed or nonexistent. This check exists
    purely to reject plaintext IPs/hostnames/https:// *before* any network
    call, so a typo or a leftover TCP-era command can never silently leak
    real IP metadata.

    Raises ValueError (never sys.exit — this is a pure, unit-testable function).
    """
    candidate = raw.strip().rstrip("/")

    if "://" in candidate:
        scheme, _, rest = candidate.partition("://")
        if scheme.lower() != "http":
            raise ValueError(
                f"unsupported scheme '{scheme}://' — only bare .onion addresses "
                f"or 'http://<onion>' are accepted (not https:// — Tor already "
                f"provides the encrypted transport)"
            )
        candidate = rest

    host_part = candidate.split("/", 1)[0]
    host, _, port = host_part.partition(":")

    if not _ONION_V3_RE.match(host.lower()):
        raise ValueError(
            "not a valid Tor v3 .onion address "
            "(expected 56 base32 chars + '.onion', e.g. '<56chars>.onion')"
        )
    if port and not port.isdigit():
        raise ValueError(f"invalid port '{port}'")

    return f"http://{host.lower()}" + (f":{port}" if port else "")


def _require_onion_relay(raw: str) -> str:
    """CLI boundary wrapper: pretty-print rejection + exit, reusing the ANSI helpers."""
    try:
        return normalize_relay_url(raw)
    except ValueError as exc:
        print(f"\n  {RED}{BOLD}✗ Invalid relay address: {raw!r}{RESET}")
        print(f"  {RED}  {exc}{RESET}")
        print(f"  {DIM}  AetherNode only connects to Tor v3 .onion hidden services via SOCKS5.{RESET}\n")
        sys.exit(1)


def _assert_onion_host(url: str) -> None:
    """
    Defense-in-depth re-check of the .onion-only invariant, run again here at
    the actual network-call boundary. The CLI entry point already validates
    the relay address via _require_onion_relay before this is ever reached
    through main(), but _http_post/_http_get are ordinary importable
    functions — any caller that reaches them without going through main()
    (a test harness, a future library/GUI wrapper) must not be able to make
    this module send a request anywhere but a Tor v3 hidden service.
    """
    host = urllib.parse.urlsplit(url).hostname or ""
    if not _ONION_V3_RE.match(host.lower()):
        raise ValueError(f"refusing to contact a non-.onion host: {host!r}")


class _SocksHTTPConnection(http.client.HTTPConnection):
    """
    HTTPConnection that tunnels through a local Tor SOCKS5 proxy.

    rdns=True is critical: it forces .onion hostname "resolution" to happen
    *inside* Tor over the SOCKS protocol, instead of via a local DNS lookup
    before the SOCKS handshake. .onion names are not real DNS names — a local
    resolver would either fail outright or, on a misconfigured system, leak
    the .onion hostname to whatever DNS resolver the OS is configured with.
    Never set rdns=False here.
    """
    def connect(self):
        self.sock = socks.socksocket()
        self.sock.set_proxy(socks.SOCKS5, SOCKS_HOST, SOCKS_PORT, rdns=True)
        self.sock.settimeout(self.timeout)
        self.sock.connect((self.host, self.port))


class _SocksHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_SocksHTTPConnection, req)


_opener = None


def _get_opener():
    global _opener
    if _opener is None:
        # ProxyHandler({}) explicitly disables urllib's automatic
        # environment-variable proxy detection (http_proxy/https_proxy). If
        # left default, an env-configured HTTP proxy could silently intercept
        # traffic ahead of our SOCKS5/_SocksHTTPHandler — a real leak vector
        # this feature exists to close.
        _opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _SocksHTTPHandler)
    return _opener


# ─── Network Helpers ──────────────────────────────────────────────────────────

def _read_json_object(resp) -> dict:
    """Read a bounded relay response and require a JSON object."""
    data = resp.read(_MAX_RESPONSE_BYTES + 1)
    if len(data) > _MAX_RESPONSE_BYTES:
        raise ConnectionError(f"Relay response exceeds {_MAX_RESPONSE_BYTES} bytes")
    try:
        value = json.loads(data)
    except ValueError as exc:
        raise ConnectionError("Relay returned invalid JSON") from exc
    if not isinstance(value, dict):
        raise ConnectionError("Relay returned a JSON value that is not an object")
    return value


def _validated_max_ttl(value) -> int:
    """A positive integer number of seconds, clamped to the client's own bound."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"Relay reported an invalid max_ttl_seconds: {value!r}")
    return min(value, _MAX_CLIENT_LOOKBACK_SECONDS)


def _http_post(url: str, body: dict) -> dict:
    """POST JSON to relay over Tor. Raises ConnectionError with a human-readable message."""
    try:
        _assert_onion_host(url)
    except ValueError as exc:
        raise ConnectionError(str(exc)) from exc
    data = json.dumps(body).encode()
    req  = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "User-Agent":   "AetherNode/1.0",
        },
        method="POST",
    )
    try:
        with _get_opener().open(req, timeout=_HTTP_TIMEOUT) as resp:
            return _read_json_object(resp)
    except urllib.error.HTTPError as exc:
        detail = exc.read(_MAX_ERROR_DETAIL_BYTES).decode(errors="replace")
        raise ConnectionError(f"HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise ConnectionError(
            f"Cannot reach relay via Tor SOCKS5 proxy {SOCKS_HOST}:{SOCKS_PORT} "
            f"({exc.reason}). Is Tor running and listening on that port?"
        ) from exc
    except (socket.timeout, http.client.RemoteDisconnected) as exc:
        raise ConnectionError(
            "Connection timed out or was dropped (Tor circuit build can take "
            "longer than a direct connection — try again)"
        ) from exc


def _http_get(url: str) -> dict:
    """GET JSON from relay over Tor. Raises ConnectionError with a human-readable message."""
    try:
        _assert_onion_host(url)
    except ValueError as exc:
        raise ConnectionError(str(exc)) from exc
    req = urllib.request.Request(url, headers={"User-Agent": "AetherNode/1.0"})
    try:
        with _get_opener().open(req, timeout=_HTTP_TIMEOUT) as resp:
            return _read_json_object(resp)
    except urllib.error.HTTPError as exc:
        detail = exc.read(_MAX_ERROR_DETAIL_BYTES).decode(errors="replace")
        raise ConnectionError(f"HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise ConnectionError(
            f"Cannot reach relay via Tor SOCKS5 proxy {SOCKS_HOST}:{SOCKS_PORT} "
            f"({exc.reason}). Is Tor running and listening on that port?"
        ) from exc
    except (socket.timeout, http.client.RemoteDisconnected) as exc:
        raise ConnectionError(
            "Connection timed out or was dropped (Tor circuit build can take "
            "longer than a direct connection — try again)"
        ) from exc


# ─── Banner ───────────────────────────────────────────────────────────────────

def show_banner(stream=None, sleep=time.sleep, size=None, manifesto: bool = False, name=None,
                short_line: bool = False) -> None:
    """The intro banner (see banner.py). Shown by register and chat only;
    send, fetch and delete stay plain for scripts."""
    banner.play_intro(stream or sys.stdout, sleep=sleep, size=size, manifesto=manifesto, name=name,
                      short_line=short_line)


# ─── Command: register ────────────────────────────────────────────────────────

def derive_inbox_secret(private_key) -> bytes:
    """
    The inbox secret behind this identity's address (see protocol.py §
    Secret Inbox Addresses). Derived from the private exponent, so it needs
    no extra file and is protected exactly like the key itself; a new key
    means a new address.
    """
    d = private_key.private_numbers().d
    d_bytes = d.to_bytes((d.bit_length() + 7) // 8, "big")
    return hmac.new(d_bytes, b"aether-inbox-secret-v1", hashlib.sha256).digest()


def my_address(private_key) -> str:
    pub_der = base64.b64decode(pubkey_to_b64(private_key.public_key()))
    return format_address(pub_der, derive_inbox_secret(private_key))


def _anim() -> bool:
    """Animate only on a real terminal (see banner.animated)."""
    return banner.animated(sys.stdout)


@contextlib.contextmanager
def _step(label: str):
    """A step of a command: a spinner then a tick on a terminal, the plain
    "label... done" (or "failed") line anywhere else."""
    if _anim():
        spinner = banner.Spinner(sys.stdout, label).start()
        try:
            yield
        except BaseException:
            spinner.finish(False)
            raise
        spinner.finish(True)
    else:
        print(f"  {DIM}{label}...{RESET}", end=" ", flush=True)
        try:
            yield
        except BaseException:
            print(f"{RED}failed{RESET}")
            raise
        print(f"{GREEN}done{RESET}")


def cmd_register(private_key):
    """
    Display the user's address: public key plus inbox secret. Only people
    given this address (in person, e.g. by QR) can reach the inbox.
    """
    address = my_address(private_key)
    show_banner(manifesto=True, name=load_profile_name())
    _mark_intro_seen()
    print(f"\n{BOLD}{CYAN}  ╔══════════════════════════════════════╗{RESET}")
    print(f"{BOLD}{CYAN}  ║       AetherNode Identity            ║{RESET}")
    print(f"{BOLD}{CYAN}  ╚══════════════════════════════════════╝{RESET}")
    print(f"\n  {DIM}This is your address. Give it only to people you want to hear from,{RESET}")
    print(f"  {DIM}ideally in person (e.g. as a QR code): anyone holding it can write to you.{RESET}")
    print(f"\n  {BOLD}Address:{RESET}")
    if _anim():
        print()
        banner.reveal(sys.stdout, address, GREEN)
        print(f"\n  {DIM}Fingerprint : {address_fingerprint(address)}  (compare it in person){RESET}")
    else:
        print(f"\n  {GREEN}{address}{RESET}")
    print(f"\n  {DIM}Private key : {PRIV_KEY_FILE}{RESET}")
    print(f"  {DIM}Public key  : {PUB_KEY_FILE}{RESET}\n")


# ─── Command: send ────────────────────────────────────────────────────────────

def _signed_payload(private_key, recipient_pub_der: bytes, recipient_secret: bytes, enc: dict,
                    ttl_seconds: int) -> dict:
    """The signed /publish body for an already encrypted message, addressed
    with today's inbox id of the recipient."""
    now = datetime.now(timezone.utc)
    payload = {
        "version":       "1",
        "sender_pubkey": pubkey_to_b64(private_key.public_key()),
        "recipient_id":  inbox_recipient_id(inbox_day_key(recipient_secret, day_bucket(now)), recipient_pub_der),
        "encrypted_key": enc["encrypted_key"],
        "nonce":         enc["nonce"],
        "ciphertext":    enc["ciphertext"],
        "timestamp":     now.isoformat(),
        "expires_at":    (now + timedelta(seconds=ttl_seconds)).isoformat(),
    }
    payload["signature"] = sign_payload(payload, private_key)
    return payload


def build_message_payload(private_key, recipient_address: str, message: str,
                          ttl_seconds: int = DEFAULT_TTL_SECONDS, sender_name=None) -> dict:
    """Encrypt `message` (with `sender_name` inside, if given) for
    `recipient_address` and sign it. Raises ValueError for a bad address or
    an oversized message."""
    recipient_pub_der, recipient_secret = parse_address(recipient_address)
    enc = encrypt_message(wrap_text(message, sender_name), serialization.load_der_public_key(recipient_pub_der))
    return _signed_payload(private_key, recipient_pub_der, recipient_secret, enc, ttl_seconds)


def cmd_send(private_key, relay_url: str, recipient_address: str, message: str, ttl_seconds: int = DEFAULT_TTL_SECONDS):
    """Encrypt the message for the recipient, sign it, and POST to the relay."""
    print(f"\n{BOLD}{CYAN}  AetherNode — Sending Message{RESET}")
    print(f"  {'─' * 50}")

    # Parse the recipient's address: public key + inbox secret
    try:
        recipient_pub_der, recipient_secret = parse_address(recipient_address)
        recipient_public_key = serialization.load_der_public_key(recipient_pub_der)
    except ValueError as exc:
        print(f"\n  {RED}✗ {exc}{RESET}\n")
        sys.exit(1)

    # Step 1: Hybrid encrypt
    try:
        with _step("[1/3] Encrypting  (AES-256-GCM + RSA-OAEP)"):
            enc = encrypt_message(wrap_text(message, load_profile_name()), recipient_public_key)
    except ValueError as exc:
        print(f"\n  {RED}✗ {_safe_display(exc)}{RESET}\n")
        sys.exit(1)

    # Step 2: Build and sign payload
    with _step("[2/3] Signing     (RSA-PSS + SHA-256)"):
        payload = _signed_payload(private_key, recipient_pub_der, recipient_secret, enc, ttl_seconds)

    # Step 3: Broadcast to relay
    try:
        with _step(f"[3/3] Broadcasting to {relay_url}"):
            result = _http_post(f"{relay_url}/publish", payload)
    except ConnectionError as exc:
        print(f"\n  {RED}✗ {_safe_display(exc)}{RESET}\n")
        sys.exit(1)
    relay_id = _safe_display(result.get("id", "?"))
    if _anim():
        print()
        banner.celebrate(sys.stdout, f"✓ Message delivered  (relay ID: {relay_id})")
        print()
    else:
        print(f"\n  {GREEN}{BOLD}✓ Message delivered  (relay ID: {relay_id}){RESET}\n")


# ─── Command: fetch ───────────────────────────────────────────────────────────

def _candidate_inbox(pubkey_der: bytes, inbox_secret: bytes, max_ttl_seconds: int,
                     include_tomorrow: bool = False) -> dict:
    """
    {recipient_id: day_key} for every inbox id a message addressed to this identity could
    still legitimately be using: today's, plus one for every day back
    through the relay's own retention window (a message sent up to
    max_ttl_seconds ago and not yet expired could have been addressed with
    any of those days' identifiers), plus one extra buffer day for clock
    skew between this client and whoever sent the message. With
    include_tomorrow, also tomorrow's id, for a sender whose clock already
    passed 00:00 UTC (only sent to relays that advertise room for it).
    """
    lookback_days = -(-max_ttl_seconds // 86400) + 1  # ceil(max_ttl/86400) + 1-day buffer
    now = datetime.now(timezone.utc)
    candidates = {}
    for offset in range(-1 if include_tomorrow else 0, lookback_days + 1):  # inclusive of today
        day_key = inbox_day_key(inbox_secret, day_bucket(now - timedelta(days=offset)))
        candidates[inbox_recipient_id(day_key, pubkey_der)] = day_key
    return candidates


def _relay_accepts_tomorrow(health: dict, max_ttl_seconds: int) -> bool:
    """Older relays cap /fetch at ceil(max_ttl/1 day) + 2 ids and do not
    advertise max_fetch_ids; only add tomorrow's id where it fits."""
    cap = health.get("max_fetch_ids")
    needed = -(-max_ttl_seconds // 86400) + 3
    return isinstance(cap, int) and not isinstance(cap, bool) and cap >= needed


def _fetch_inbox(private_key, relay_url: str):
    """(messages, {recipient_id: day_key}) for this identity on the relay.
    Raises ConnectionError if the relay cannot be reached, ValueError if it
    reports an invalid max_ttl_seconds or a 'messages' field that is not a list."""
    my_pubkey_der = base64.b64decode(pubkey_to_b64(private_key.public_key()))
    health = _http_get(f"{relay_url}/health")
    max_ttl_seconds = _validated_max_ttl(health.get("max_ttl_seconds", DEFAULT_MAX_TTL_SECONDS_FALLBACK))
    candidates = _candidate_inbox(my_pubkey_der, derive_inbox_secret(private_key), max_ttl_seconds,
                                  include_tomorrow=_relay_accepts_tomorrow(health, max_ttl_seconds))
    result = _http_post(f"{relay_url}/fetch", {"ids": list(candidates)})
    messages = result.get("messages", [])
    if not isinstance(messages, list):
        raise ValueError("Relay returned a malformed 'messages' field")
    return messages, candidates


def cmd_fetch(private_key, relay_url: str, delete_after_read: bool = False):
    """Fetch messages from the relay, verify signatures, and decrypt."""
    print(f"\n{BOLD}{CYAN}  AetherNode — Inbox{RESET}")
    print(f"  {'─' * 50}")

    if delete_after_read:
        print(f"  {YELLOW}! --delete-after-read reveals your permanent public key to the "
              f"relay and its trusted peers for every message deleted this run — see README "
              f"§ Data Retention.{RESET}")

    anim = _anim()
    spinner = banner.Spinner(sys.stdout, "Scanning your inbox").start() if anim else None
    try:
        messages, candidates = _fetch_inbox(private_key, relay_url)
    except (ConnectionError, ValueError) as exc:
        if spinner:
            spinner.finish(False)
        print(f"\n  {RED}✗ {_safe_display(exc)}{RESET}\n")
        sys.exit(1)
    if spinner:
        spinner.finish(True)
    names = _contact_names_by_pubkey()
    bar = banner.card_side(sys.stdout) if anim else ""
    end_line = banner.card_bottom(sys.stdout) if anim else f"  {'─' * 50}"

    if not messages:
        print(f"\n  {DIM}No messages found for this identity.{RESET}\n")
        return

    print(f"\n  {DIM}{len(messages)} message(s) found.{RESET}\n")

    for idx, msg in enumerate(messages, 1):
        if not isinstance(msg, dict) or not isinstance(msg.get("sender_pubkey"), str):
            print(f"  {BOLD}Message {idx}{RESET}")
            print(f"  {RED}✗ Malformed message skipped{RESET}")
            print(f"  {'─' * 50}")
            continue
        ts           = msg.get("timestamp", "unknown time")
        sender_pubkey = msg.get("sender_pubkey", "")
        contact = names.get(sender_pubkey)
        print(banner.card_top(sys.stdout, f"Message {idx}") if anim else f"  {BOLD}Message {idx}{RESET}")
        print(f"  {bar}{DIM}Time : {_safe_display(ts)}{RESET}")

        # Verify the sender's signature before trusting any content
        if verify_payload_signature(msg):
            print(f"  {bar}{GREEN}{BOLD}✓ Signature verified — message is authentic and unmodified{RESET}")
        else:
            print(f"  {bar}{DIM}From : {_safe_display(contact or f'unknown ({str(sender_pubkey)[:24]}...)')}{RESET}")
            print(f"  {bar}{RED}{BOLD}✗ Signature INVALID — possible forgery or relay tampering{RESET}")
            print(f"  {bar}{RED}  Refusing to decrypt untrusted message.{RESET}")
            print(end_line)
            continue

        # Decrypt using our private key
        decrypted = False
        try:
            plaintext = decrypt_message(msg, private_key)
            text, claimed = unwrap_text(plaintext)
            file_part = unwrap_file(plaintext)
            decrypted = True
        except Exception as exc:
            print(f"  {bar}{DIM}From : {_safe_display(contact or f'unknown ({str(sender_pubkey)[:24]}...)')}{RESET}")
            print(f"  {bar}{RED}✗ Decryption failed (message may not be addressed to you): {_safe_display(exc)}{RESET}")
        if decrypted:
            # A chosen name never hides who signed: a saved contact keeps its
            # saved name beside it, a stranger's name is marked unverified.
            if contact and claimed:
                sender_label = f"{claimed} ({contact})"
                _remember_peer_name(sender_pubkey, claimed)
            elif contact:
                sender_label = contact
            elif claimed:
                sender_label = f"{claimed} (unverified, unknown key {str(sender_pubkey)[:24]}...)"
            else:
                sender_label = f"unknown ({str(sender_pubkey)[:24]}...)"
            print(f"  {bar}{DIM}From : {_safe_display(sender_label)}{RESET}")
            if file_part is not None:
                print(f"  {bar}{CYAN}📎 File {_safe_display(safe_filename(file_part['name']))}, part "
                      f"{file_part['part'] + 1} of {file_part['parts']} (open the chat to save it){RESET}")
            elif is_name_announcement(text, claimed):
                print(f"  {bar}{CYAN}~ Name: {_safe_display(claimed)}{RESET}")
            elif anim:
                banner.typewrite(sys.stdout, f"  {bar}{BOLD}Content :{RESET} ", _safe_display(text, multiline=True))
            else:
                print(f"  {bar}{BOLD}Content :{RESET} {_safe_display(text, multiline=True)}")

        # A 4th, explicit status line whenever --delete-after-read is set —
        # a network failure here must never be silent, or the user could be
        # left believing sanitization happened when it didn't.
        day_key = candidates.get(msg.get("recipient_id"))
        if delete_after_read and decrypted and day_key is None:
            print(f"  {bar}{YELLOW}~ Not deleted: this message is not addressed to one of your current inbox ids{RESET}")
        elif delete_after_read and decrypted:
            target_signature = msg.get("signature", "")
            try:
                delete_result = _http_post(f"{relay_url}/delete",
                                           _build_delete_payload(private_key, target_signature, day_key))
                if delete_result.get("status") == "deleted":
                    print(f"  {bar}{GREEN}✓ Deleted from relay (propagating across mesh){RESET}")
                else:
                    print(f"  {bar}{YELLOW}~ Delete not yet confirmed (status: {_safe_display(delete_result.get('status', 'unknown'))}){RESET}")
            except ConnectionError as exc:
                print(f"  {bar}{RED}✗ Delete-after-read failed: {_safe_display(exc)}{RESET}")

        print(end_line)

    print()


# ─── Contacts, default relay and chat ─────────────────────────────────────────
# Saving a contact's address once lets a person write by name. contacts.json
# holds other people's inbox secrets, so it is written owner-only like the
# key. Nothing of a conversation is stored on disk.

_CONTACT_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
_CONTACT_NAME_RULE = "Contact name must be 1 to 32 characters: letters, digits, '_', '-' or '.'"
DEFAULT_POLL_SECONDS = 15


def _contacts_file() -> Path:
    return _KEY_DIR / "contacts.json"


def _config_file() -> Path:
    return _KEY_DIR / "config.json"


def _read_json_file(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path.name} is unreadable: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} is unreadable: not a JSON object")
    return data


def _write_json_file(path: Path, data: dict) -> None:
    _KEY_DIR.mkdir(parents=True, exist_ok=True)
    write_private_file(path, (json.dumps(data, indent=2, sort_keys=True) + "\n").encode())


_SEEN_LIMIT = 5000


def _seen_file() -> Path:
    return _KEY_DIR / "seen.json"


def _seen_key(signature: str) -> str:
    """What seen.json stores for a message: a hash of its signature, never
    the signature itself or anything of its content."""
    return hashlib.sha256(signature.encode("utf-8", "replace")).hexdigest()[:32]


def load_seen() -> dict:
    """{hash: expires_at} of messages the chat already showed; an unreadable
    file counts as empty (the chat then shows them again, nothing worse)."""
    try:
        seen = _read_json_file(_seen_file()).get("seen")
    except ValueError:
        return {}
    if not isinstance(seen, dict):
        return {}
    return {k: v for k, v in seen.items() if isinstance(k, str) and isinstance(v, str)}


def save_seen(seen: dict) -> None:
    """Keep entries not yet expired (the relay drops those messages anyway),
    at most _SEEN_LIMIT of them, the latest to expire first."""
    now = datetime.now(timezone.utc)

    def expiry(value):
        try:
            when = datetime.fromisoformat(value)
            return when if when.tzinfo else when.replace(tzinfo=timezone.utc)
        except ValueError:
            return now + timedelta(days=30)

    alive = sorted(((k, v) for k, v in seen.items() if expiry(v) > now), key=lambda kv: expiry(kv[1]), reverse=True)
    try:
        _write_json_file(_seen_file(), {"version": 1, "seen": dict(alive[:_SEEN_LIMIT])})
    except OSError:
        pass


def load_contacts() -> dict:
    """{name: address} of saved contacts; entries that no longer parse are skipped."""
    contacts = _read_json_file(_contacts_file()).get("contacts", {})
    if not isinstance(contacts, dict):
        return {}
    valid = {}
    for name, address in contacts.items():
        if isinstance(name, str) and _CONTACT_NAME_RE.match(name) and isinstance(address, str):
            try:
                parse_address(address)
            except ValueError:
                continue
            valid[name] = address
    return valid


def address_fingerprint(address: str) -> str:
    """Short public-key fingerprint, to compare with the contact in person."""
    pub_der, _ = parse_address(address)
    digest = hashlib.sha256(pub_der).hexdigest()[:16]
    return " ".join(digest[i:i + 4] for i in range(0, 16, 4))


def _contact_names_by_pubkey() -> dict:
    """{sender_pubkey base64: contact name}, as relays carry sender_pubkey."""
    try:
        contacts = load_contacts()
    except ValueError:
        return {}
    return {base64.b64encode(parse_address(a)[0]).decode(): n for n, a in contacts.items()}


def cmd_add(private_key, name: str, address: str, replace: bool = False):
    """Save a contact's address under a name."""
    if not isinstance(name, str) or not _CONTACT_NAME_RE.match(name):
        print(f"\n  {RED}✗ {_CONTACT_NAME_RULE}{RESET}\n")
        sys.exit(1)
    try:
        parse_address(address)
    except ValueError as exc:
        print(f"\n  {RED}✗ {_safe_display(exc)}{RESET}\n")
        sys.exit(1)
    if address == my_address(private_key):
        print(f"\n  {RED}✗ That is your own address{RESET}\n")
        sys.exit(1)
    try:
        data = _read_json_file(_contacts_file())
    except ValueError as exc:
        print(f"\n  {RED}✗ {_safe_display(exc)}{RESET}\n")
        sys.exit(1)
    contacts = data.get("contacts") if isinstance(data.get("contacts"), dict) else {}
    if name in contacts and not replace:
        print(f"\n  {RED}✗ A contact named '{name}' already exists (use --replace to change it){RESET}\n")
        sys.exit(1)
    contacts[name] = address
    if _anim():
        print()
        with _step("Saving contact"):
            _write_json_file(_contacts_file(), {"version": 1, "contacts": contacts})
        banner.celebrate(sys.stdout, f"✓ Contact '{name}' saved")
        print(f"  {DIM}fingerprint {address_fingerprint(address)}{RESET}")
    else:
        _write_json_file(_contacts_file(), {"version": 1, "contacts": contacts})
        print(f"\n  {GREEN}✓ Contact '{name}' saved{RESET}  {DIM}fingerprint {address_fingerprint(address)}{RESET}")
    print(f"  {DIM}Compare this fingerprint with {name} in person. Then: python client.py chat {name}{RESET}\n")


def cmd_contacts(private_key):
    """List saved contacts with their fingerprints (never their addresses)."""
    try:
        contacts = load_contacts()
    except ValueError as exc:
        print(f"\n  {RED}✗ {_safe_display(exc)}{RESET}\n")
        sys.exit(1)
    print(f"\n{BOLD}{CYAN}  AetherNode — Contacts{RESET}")
    print(f"  {'─' * 50}")
    if not contacts:
        print(f"  {DIM}No contacts yet. Add one with: python client.py add <name> <address>{RESET}\n")
        return
    rows = []
    for name in sorted(contacts):
        chosen = load_peer_name(base64.b64encode(parse_address(contacts[name])[0]).decode())
        label = f"{name} ({chosen})" if chosen else name
        rows.append((_safe_display(label), address_fingerprint(contacts[name])))
    if _anim():
        banner.table(sys.stdout, rows)
    else:
        for label, fingerprint in rows:
            print(f"  {BOLD}{label:<32}{RESET} {DIM}{fingerprint}{RESET}")
    print()


def cmd_set_relay(raw: str):
    """Save the default relay used by chat."""
    try:
        relay_url = normalize_relay_url(raw)
    except ValueError as exc:
        print(f"\n  {RED}✗ {_safe_display(exc)}{RESET}\n")
        sys.exit(1)
    try:
        config = _read_json_file(_config_file())
    except ValueError:
        config = {}
    config["relay"] = relay_url
    _write_json_file(_config_file(), config)
    print(f"\n  {GREEN}✓ Default relay saved{RESET}  {DIM}{relay_url}{RESET}\n")


def _saved_relay():
    try:
        raw = _read_json_file(_config_file()).get("relay")
        return normalize_relay_url(raw) if isinstance(raw, str) else None
    except ValueError:
        return None


# ─── Profile: your name, kept on this machine only ────────────────────────────

_NAME_RULE = "Your name must be 1 to 32 visible characters."


def _valid_name(raw) -> str | None:
    """The trimmed name, or None if it is empty, too long, or holds control,
    format (bidi) or other invisible characters."""
    if not isinstance(raw, str):
        return None
    name = raw.strip()
    if not 1 <= len(name) <= 32:
        return None
    if any(unicodedata.category(ch)[0] in ("C", "Z") and ch != " " for ch in name):
        return None
    return name


def load_profile_name():
    try:
        return _valid_name(_read_json_file(_config_file()).get("name"))
    except ValueError:
        return None


def _interactive(stdin=None, stdout=None) -> bool:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    try:
        return bool(stdin.isatty() and stdout.isatty())
    except (AttributeError, ValueError):
        return False


def ensure_name(input_fn=input):
    """Ask for the user's name once and keep it in config.json. It is shown
    in the welcome and the chat, and travels inside your encrypted messages
    so the people you write to see it; the relay never sees it."""
    name = load_profile_name()
    if name:
        return name
    for _ in range(5):
        try:
            answer = input_fn("  What's your name? (shown to the people you write to) ")
        except (EOFError, KeyboardInterrupt):
            return None
        name = _valid_name(answer)
        if name:
            try:
                config = _read_json_file(_config_file())
            except ValueError:
                config = {}
            config["name"] = name
            _write_json_file(_config_file(), config)
            return name
        print(f"  {YELLOW}{_NAME_RULE}{RESET}")
    return None


_ENVELOPE = "msg-v2"


def wrap_text(text: str, name=None) -> str:
    """The text to encrypt: with your name, a small JSON envelope the relay
    never sees (it is encrypted with the text); without, the text as is."""
    if not name:
        return text
    return json.dumps({"aether": _ENVELOPE, "from": name, "text": text}, ensure_ascii=False,
                      separators=(",", ":"))


def unwrap_text(plaintext: str):
    """(text, sender's chosen name or None). Anything that is not a valid
    envelope is plain text from an older client; an invalid name is dropped."""
    if not plaintext.startswith('{"aether":'):
        return plaintext, None
    try:
        data = json.loads(plaintext)
    except ValueError:
        return plaintext, None
    if not isinstance(data, dict) or data.get("aether") != _ENVELOPE or not isinstance(data.get("text"), str):
        return plaintext, None
    return data["text"], _valid_name(data.get("from"))


# ─── Files in the chat ───────────────────────────────────────────────────────
# A file travels as ordinary encrypted, signed messages, each padded to the
# same 64 KB size, so the relay sees neither that it is a file nor its name.
# Each part keeps "text": "" in its envelope: an older client takes it for a
# silent name announcement instead of showing raw JSON.

MAX_FILE_BYTES = 1024 * 1024
FILE_CHUNK_BYTES = 45_000  # base64 and the envelope still fit the 64 KB bucket
_MAX_FILE_PARTS = -(-MAX_FILE_BYTES // FILE_CHUNK_BYTES)
_MAX_PENDING_FILES = 3     # unfinished files kept per contact
_FILE_RETRY_SECONDS = 6    # the relay refills one message per sender every 6 s
_FILE_RETRIES = 5
_FILE_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_BLOCKED_EXTENSIONS = {".exe", ".bat", ".cmd", ".com", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".msi",
                       ".scr", ".lnk", ".hta", ".jar", ".dll", ".pif", ".reg", ".wsf", ".cpl"}
_RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                   *(f"LPT{i}" for i in range(1, 10))}


def _human_size(size: int) -> str:
    return f"{size} B" if size < 1024 else f"{-(-size // 1024)} KB"


def _too_large(name: str, size: int) -> str:
    return f"{name} is too large: {-(-size // 1024)} KB, the limit is {MAX_FILE_BYTES // 1024} KB."


def safe_filename(raw) -> str:
    """A name that is safe to create in the Downloads folder: no folder part,
    no control or invisible characters, no Windows reserved name, at most 100
    characters with the extension kept, and programs renamed so that a
    double-click cannot run them."""
    name = str(raw).replace("\\", "/").split("/")[-1]
    name = "".join(c for c in name if c.isprintable() and c not in '<>:"|?*'
                   and unicodedata.category(c) != "Cf")
    name = name.strip().strip(". ").strip() or "file"
    stem, ext = (name.rsplit(".", 1)[0], "." + name.rsplit(".", 1)[1]) if "." in name else (name, "")
    if len(ext) > 16:
        stem, ext = name, ""
    if stem.split(".")[0].upper() in _RESERVED_NAMES:
        name, stem = "_" + name, "_" + stem
    if len(name) > 100:
        name = stem[:100 - len(ext)] + ext
    if ext.lower() in _BLOCKED_EXTENSIONS:
        name += ".blocked"
    return name


def _downloads_dir() -> Path:
    return Path(os.environ.get("AETHER_DOWNLOADS") or Path.home() / "Downloads" / "AetherNode")


def _unique_path(folder: Path, name: str) -> Path:
    path = folder / name
    stem, dot, ext = name.rpartition(".") if "." in name else (name, "", "")
    n = 2
    while path.exists():
        path = folder / (f"{stem} ({n}).{ext}" if dot else f"{name} ({n})")
        n += 1
    return path


def build_file_payloads(private_key, recipient_address: str, data: bytes, filename: str,
                        sender_name=None, ttl_seconds: int = DEFAULT_TTL_SECONDS, _file_id=None) -> list:
    """The /publish bodies that carry `data` as a file named `filename`.
    Raises ValueError for an empty or too large file or a bad address."""
    name = str(filename)[:255]
    if not data:
        raise ValueError(f"{name} is empty.")
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(_too_large(name, len(data)))
    recipient_pub_der, recipient_secret = parse_address(recipient_address)
    public_key = serialization.load_der_public_key(recipient_pub_der)
    meta = {"id": _file_id or os.urandom(8).hex(), "name": name, "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "parts": -(-len(data) // FILE_CHUNK_BYTES)}
    payloads = []
    for part in range(meta["parts"]):
        chunk = data[part * FILE_CHUNK_BYTES:(part + 1) * FILE_CHUNK_BYTES]
        envelope = {"aether": _ENVELOPE, "text": "",
                    "file": {**meta, "part": part, "data": base64.b64encode(chunk).decode()}}
        if sender_name:
            envelope["from"] = sender_name
        enc = encrypt_message(json.dumps(envelope, ensure_ascii=False, separators=(",", ":")), public_key)
        payloads.append(_signed_payload(private_key, recipient_pub_der, recipient_secret, enc, ttl_seconds))
    return payloads


def unwrap_file(plaintext: str):
    """The file part inside a decrypted message (its data as bytes), or None
    if the message is not a well-formed file part."""
    if not isinstance(plaintext, str) or not plaintext.startswith('{"aether":'):
        return None
    try:
        data = json.loads(plaintext)
        f = data["file"]
        if data.get("aether") != _ENVELOPE or not isinstance(f, dict):
            return None
        size, parts, part = f["size"], f["parts"], f["part"]
        if not (isinstance(f["id"], str) and _FILE_ID_RE.match(f["id"])
                and isinstance(f["sha256"], str) and _SHA256_RE.match(f["sha256"])
                and isinstance(f["name"], str) and 0 < len(f["name"]) <= 255
                and all(type(v) is int for v in (size, parts, part))
                and 0 < size <= MAX_FILE_BYTES and parts == -(-size // FILE_CHUNK_BYTES)
                and 0 <= part < parts and isinstance(f["data"], str)):
            return None
        chunk = base64.b64decode(f["data"], validate=True)
    except (ValueError, KeyError, TypeError):
        return None
    expected = FILE_CHUNK_BYTES if part < parts - 1 else size - FILE_CHUNK_BYTES * (parts - 1)
    if len(chunk) != expected:
        return None
    return {"id": f["id"], "name": f["name"], "size": size, "sha256": f["sha256"],
            "parts": parts, "part": part, "data": chunk}


def _store_file_part(sender_pubkey_b64: str, f: dict):
    """Keep one part; once all have arrived, check the whole file and save it.
    Returns ("waiting" | "ignored" | "damaged" | "saved", saved path or None)."""
    base = _KEY_DIR / "incoming" / _peer_key(sender_pubkey_b64)
    folder = base / f["id"]
    meta = {k: f[k] for k in ("name", "size", "sha256", "parts")}
    try:
        if not folder.is_dir():
            waiting = [d for d in base.iterdir() if d.is_dir()] if base.is_dir() else []
            if len(waiting) >= _MAX_PENDING_FILES:
                return "ignored", None
            folder.mkdir(parents=True)
            (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
        elif json.loads((folder / "meta.json").read_text(encoding="utf-8")) != meta:
            return "ignored", None
        part_path = folder / f"{f['part']}.part"
        if not part_path.exists():
            part_path.write_bytes(f["data"])
        if len(list(folder.glob("*.part"))) < f["parts"]:
            return "waiting", None
        data = b"".join((folder / f"{i}.part").read_bytes() for i in range(f["parts"]))
    except (OSError, ValueError):
        return "ignored", None
    shutil.rmtree(folder, ignore_errors=True)
    if len(data) != f["size"] or hashlib.sha256(data).hexdigest() != f["sha256"]:
        return "damaged", None
    target = _downloads_dir()
    target.mkdir(parents=True, exist_ok=True)
    path = _unique_path(target, safe_filename(f["name"]))
    with open(path, "xb") as out:
        out.write(data)
    return "saved", path


def _peer_key(pubkey_b64: str) -> str:
    try:
        der = base64.b64decode(pubkey_b64, validate=True)
    except (ValueError, TypeError):
        der = str(pubkey_b64).encode()
    return hashlib.sha256(der).hexdigest()[:32]


def load_peer_name(pubkey_b64: str):
    """The name a saved contact chose, as last seen in a verified message."""
    try:
        names = _read_json_file(_config_file()).get("peer_names")
    except ValueError:
        return None
    return _valid_name(names.get(_peer_key(pubkey_b64))) if isinstance(names, dict) else None


def _remember_peer_name(pubkey_b64: str, name: str) -> None:
    """Called only for verified messages signed by a saved contact."""
    try:
        config = _read_json_file(_config_file())
        names = config.get("peer_names") if isinstance(config.get("peer_names"), dict) else {}
        if names.get(_peer_key(pubkey_b64)) != name:
            names[_peer_key(pubkey_b64)] = name
            config["peer_names"] = names
            _write_json_file(_config_file(), config)
    except (ValueError, OSError):
        pass


def is_name_announcement(text: str, claimed) -> bool:
    """An envelope with a valid name and no text: sent on its own when the
    sender's name is new or changed, so contacts learn it without waiting
    for a written message. Never shown as a message."""
    return bool(claimed) and text == ""


def _announcement_due(pubkey_b64: str, name: str) -> bool:
    """True unless this name was announced to this contact recently enough
    that the announcement may still be on the relay (it expires with the
    message, so an older one is sent again)."""
    try:
        names = _read_json_file(_config_file()).get("announced_names")
    except ValueError:
        return True
    entry = names.get(_peer_key(pubkey_b64)) if isinstance(names, dict) else None
    if not isinstance(entry, dict) or entry.get("name") != name:
        return True
    try:
        at = datetime.fromisoformat(str(entry.get("at")))
        if at.tzinfo is None:
            raise ValueError
    except ValueError:
        return True
    return (datetime.now(timezone.utc) - at).total_seconds() >= DEFAULT_TTL_SECONDS


def _remember_announced_name(pubkey_b64: str, name: str) -> None:
    try:
        config = _read_json_file(_config_file())
        names = config.get("announced_names") if isinstance(config.get("announced_names"), dict) else {}
        names[_peer_key(pubkey_b64)] = {"name": name,
                                        "at": datetime.now(timezone.utc).replace(microsecond=0).isoformat()}
        config["announced_names"] = names
        _write_json_file(_config_file(), config)
    except (ValueError, OSError):
        pass


def _intro_seen() -> bool:
    try:
        return bool(_read_json_file(_config_file()).get("intro_seen"))
    except ValueError:
        return False


def _mark_intro_seen() -> None:
    try:
        config = _read_json_file(_config_file())
        if not config.get("intro_seen"):
            config["intro_seen"] = True
            _write_json_file(_config_file(), config)
    except (ValueError, OSError):
        pass


class _ChatSession:
    """Shows new verified messages from one contact; others are announced."""

    def __init__(self, private_key, relay_url: str, name: str, address: str):
        self.private_key = private_key
        self.relay_url = relay_url
        self.name = name
        self.contact_pubkey_b64 = base64.b64encode(parse_address(address)[0]).decode()
        self.address = address
        self.seen = set()
        self.lock = threading.Lock()
        self.me = load_profile_name()
        self.peer = load_peer_name(self.contact_pubkey_b64)
        self.on_peer_name = None  # called with a newly chosen name (the header updates its title)
        self.anim = _anim()
        self.spinner = None  # the "sending" spinner, redrawn after any line printed meanwhile
        self.shown_before = load_seen()  # hashes of messages shown in earlier chats
        self.earlier = []  # (who, text, timestamp) kept aside on opening, shown by /history
        self.first_refresh = True
        self.erase_echo = False  # set by cmd_chat when a person types at a real console

    def say(self, line: str) -> None:
        with self.lock:
            if self.spinner:
                sys.stdout.write("\r\x1b[2K")
            print(line, flush=True)
            if self.spinner:
                self.spinner.draw()

    def history(self) -> None:
        """Show the messages kept aside when the chat opened."""
        if not self.earlier:
            self.say(f"  {DIM}No earlier messages.{RESET}")
            return
        self.say(f"  {DIM}── earlier messages ──{RESET}")
        for text, ts in self.earlier:
            self._incoming(_safe_display(self.peer or self.name), _safe_display(text, multiline=True), ts)
        self.say(f"  {DIM}── end of earlier messages ──{RESET}")

    def _incoming(self, who: str, text: str, ts) -> None:
        if not self.anim:
            self.say(f"  {CYAN}{who} >{RESET} {text}")
            return
        try:
            when = datetime.fromisoformat(str(ts)).astimezone().strftime("%H:%M")
        except (ValueError, OverflowError):
            when = ""
        with self.lock:
            if self.spinner:
                sys.stdout.write("\r\x1b[2K")
            banner.typewrite(sys.stdout, f"  {CYAN}▌{RESET} {CYAN}{BOLD}{who} > {RESET}", text,
                             f"  {DIM}{when}{RESET}" if when else "", seconds=0.25)
            if self.spinner:
                self.spinner.draw()

    def _mine(self, text: str) -> None:
        line = f"{self.me or 'me'} > {text}"
        if not self.anim:
            self.say(f"  {GREEN}{_safe_display(self.me or 'me')} >{RESET} {text}")
            return
        cols = banner.terminal_size().columns
        if "\n" in text or len(line) + 6 > cols:
            self.say(f"  {GREEN}▐ {line}{RESET} {DIM}✓{RESET}")
            return
        pad = " " * max(2, cols - 1 - len(line) - 4)
        self.say(f"{pad}{GREEN}{line}{RESET} {DIM}✓{RESET} {GREEN}▐{RESET}")

    def refresh(self) -> bool:
        """Show new messages; False if the relay could not be read."""
        try:
            messages, _ = _fetch_inbox(self.private_key, self.relay_url)
        except (ConnectionError, ValueError) as exc:
            self.say(f"  {RED}✗ {_safe_display(exc)}{RESET}")
            return False
        names = _contact_names_by_pubkey()
        others = {}
        with self.lock:
            fresh = []
            for msg in messages if isinstance(messages, list) else []:
                sig = msg.get("signature") if isinstance(msg, dict) else None
                if not isinstance(sig, str) or sig in self.seen:
                    continue
                self.seen.add(sig)
                fresh.append(msg)
        first, self.first_refresh = self.first_refresh, False
        newly_seen = {}
        for msg in fresh:
            try:
                if not verify_payload_signature(msg):
                    continue
                sender = msg.get("sender_pubkey")
                if sender != self.contact_pubkey_b64:
                    # Another sender: announced here, read in its own chat.
                    # Name announcements and messages already read are not news.
                    if _seen_key(msg["signature"]) in self.shown_before:
                        continue
                    who = names.get(sender, "")
                    try:
                        other_text, other_claimed = unwrap_text(decrypt_message(msg, self.private_key))
                    except Exception:
                        other_text, other_claimed = None, None
                    if who and other_claimed:
                        _remember_peer_name(sender, other_claimed)
                    if is_name_announcement(other_text, other_claimed):
                        continue
                    chosen = load_peer_name(sender) if who else None
                    label = f"{chosen} ({who})" if chosen and chosen != who else who
                    entry = others.setdefault(who, [label, 0])
                    entry[1] += 1
                    continue
                plaintext = decrypt_message(msg, self.private_key)
                text, claimed = unwrap_text(plaintext)
                part = unwrap_file(plaintext)
            except Exception:
                continue
            if claimed and claimed != self.peer:
                self.peer = claimed
                _remember_peer_name(sender, claimed)
                if self.on_peer_name:
                    self.on_peer_name(claimed)
            key = _seen_key(msg["signature"])
            if part is not None:
                if key in self.shown_before:
                    if part["part"] == 0:
                        self.earlier.append((f"📎 {safe_filename(part['name'])} ({_human_size(part['size'])})",
                                             msg.get("timestamp")))
                    continue
                newly_seen[key] = str(msg.get("expires_at") or "")
                self._receive_part(sender, part, msg.get("timestamp"))
                continue
            if is_name_announcement(text, claimed):
                if key not in self.shown_before:
                    newly_seen[key] = str(msg.get("expires_at") or "")
                continue
            if key in self.shown_before:
                self.earlier.append((text, msg.get("timestamp")))
                continue
            newly_seen[key] = str(msg.get("expires_at") or "")
            self._incoming(_safe_display(self.peer or self.name), _safe_display(text, multiline=True),
                           msg.get("timestamp"))
        if newly_seen or (first and self.shown_before):  # also prunes expired entries
            self.shown_before.update(newly_seen)
            save_seen(self.shown_before)
        if first and self.earlier:
            count = len(self.earlier)
            self.say(f"  {DIM}~ {count} earlier message{'s' if count > 1 else ''}. "
                     f"Type /history to show them.{RESET}")
        for who, (label, count) in sorted(others.items()):
            label = _safe_display(label) if who else "an unknown sender"
            hint = f"python client.py chat {who}" if who else "python client.py fetch"
            self.say(f"  {YELLOW}~ {count} new message{'s' if count > 1 else ''} from {label}{RESET}"
                     f"  {DIM}({hint}){RESET}")
        return True

    def announce_name(self) -> None:
        """Tell the contact my name once per change, inside an encrypted
        message with no text. A relay that cannot be reached is retried at
        the next opening; it never stops the chat."""
        me = load_profile_name()
        if not me or not _announcement_due(self.contact_pubkey_b64, me):
            return
        try:
            payload = build_message_payload(self.private_key, self.address, "", sender_name=me)
            _http_post(f"{self.relay_url}/publish", payload)
        except (ConnectionError, ValueError):
            return
        _remember_announced_name(self.contact_pubkey_b64, me)

    def _erase_echo(self, typed: str) -> None:
        """Replace the line the terminal echoed (call with self.lock held)."""
        if self.erase_echo:
            cols = max(banner.terminal_size().columns, 20)
            # cursor-up (A) stops at the scroll region's top, so it can never reach the header
            sys.stdout.write(f"\x1b[{-(-max(len(typed), 1) // cols)}A\r\x1b[J")

    def send_file(self, raw_path: str, typed: str = "") -> None:
        """Send a file of up to 1 MB in parts, waiting when the relay says
        "too fast"; refusals are shown, never raised."""
        if self.anim:
            with self.lock:
                self._erase_echo(typed)
        path_text = raw_path.strip().strip('"').strip("'").strip()
        if not path_text:
            self.say(f"  {DIM}Type /file and the file's path, or drag the file into this window.{RESET}")
            return
        path = Path(path_text).expanduser()
        shown = _safe_display(path.name)
        try:
            if not path.exists():
                raise ValueError(f"No file at {path_text}.")
            if path.is_dir():
                raise ValueError(f"{path_text} is a folder, not a file.")
            if path.stat().st_size > MAX_FILE_BYTES:
                raise ValueError(_too_large(path.name, path.stat().st_size))
            data = path.read_bytes()
            payloads = build_file_payloads(self.private_key, self.address, data, path.name, sender_name=self.me)
        except OSError as exc:
            self.say(f"  {RED}✗ Cannot read {_safe_display(path_text)}: {_safe_display(exc.strerror or exc)}{RESET}")
            return
        except ValueError as exc:
            self.say(f"  {RED}✗ {_safe_display(exc)}{RESET}")
            return
        total = len(payloads)
        for number, payload in enumerate(payloads, 1):
            refused = 0
            while True:
                try:
                    _http_post(f"{self.relay_url}/publish", payload)
                    break
                except ConnectionError as exc:
                    reason = str(exc)
                    if "HTTP 429" in reason and "quota" in reason:
                        self.say(f"  {RED}✗ {shown} not sent: the relay's daily limit for this contact is reached.{RESET}")
                        return
                    if "HTTP 429" not in reason:
                        self.say(f"  {RED}✗ {shown} not sent: {_safe_display(exc)}{RESET}")
                        return
                    refused += 1
                    if refused >= _FILE_RETRIES:
                        self.say(f"  {RED}✗ {shown} not sent: the relay kept refusing (too many messages); "
                                 f"try again in a minute.{RESET}")
                        return
                    time.sleep(_FILE_RETRY_SECONDS)
            if self.anim and total > 1:
                with self.lock:
                    sys.stdout.write(f"\r\x1b[2K  {DIM}sending {shown} {number}/{total}{RESET}")
                    sys.stdout.flush()
        if self.anim and total > 1:
            with self.lock:
                sys.stdout.write("\r\x1b[2K")
        self._mine(f"📎 {shown} ({_human_size(len(data))}) sent")

    def _receive_part(self, sender: str, part: dict, ts) -> None:
        status, path = _store_file_part(sender, part)
        who = _safe_display(self.peer or self.name)
        if status == "saved":
            self._incoming(who, f"📎 {_safe_display(path.name)} ({_human_size(part['size'])}) saved to "
                                f"{_safe_display(str(path))}", ts)
        elif status == "damaged":
            self.say(f"  {RED}✗ {_safe_display(safe_filename(part['name']))} from {who} was damaged on the way "
                     f"and was not saved.{RESET}")

    def send(self, text: str) -> None:
        spinner = None
        if self.anim:
            with self.lock:
                self._erase_echo(text)
                spinner = banner.Spinner(sys.stdout, "sending…", lock=self.lock, min_seconds=0.2)
            self.spinner = spinner.start()
        try:
            payload = build_message_payload(self.private_key, self.address, text, sender_name=self.me)
            _http_post(f"{self.relay_url}/publish", payload)
        except (ValueError, ConnectionError) as exc:
            if spinner:
                self.spinner = None
                spinner.finish(False, clear=True)
            self.say(f"  {RED}✗ not sent: {_safe_display(exc)}{RESET}")
            return
        if spinner:
            self.spinner = None
            spinner.finish(True, clear=True)
        self._mine(_safe_display(text, multiline=True))


def cmd_chat(private_key, name: str, relay=None, *, input_fn=input, poll_seconds=None,
             sleep=time.sleep, header_tick: float = 0.12):
    """Write to a saved contact by name and see their replies as they arrive.
    Enter on an empty line refreshes; /q (or Ctrl+C, Ctrl+D) quits."""
    try:
        contacts = load_contacts()
    except ValueError as exc:
        print(f"\n  {RED}✗ {_safe_display(exc)}{RESET}\n")
        sys.exit(1)
    if name not in contacts:
        shown = name if isinstance(name, str) and _CONTACT_NAME_RE.match(name) else "<name>"
        print(f"\n  {RED}✗ No contact named '{shown}'. Add one with: python client.py add {shown} <address>{RESET}\n")
        sys.exit(1)
    if relay is not None:
        relay_url = _require_onion_relay(relay)
    else:
        relay_url = _saved_relay()
        if relay_url is None:
            print(f"\n  {RED}✗ No relay configured. Run: python client.py relay <address.onion>{RESET}\n")
            sys.exit(1)
    if poll_seconds is None:
        poll_seconds = max(5, _env_int("AETHER_POLL_SECONDS", DEFAULT_POLL_SECONDS))

    first = not _intro_seen()
    show_banner(sleep=sleep, manifesto=first, name=load_profile_name(), short_line=not first)
    _mark_intro_seen()
    session = _ChatSession(private_key, relay_url, name, contacts[name])
    session.erase_echo = input_fn is input and _interactive()
    # On a large enough terminal the coin keeps spinning in a header pinned
    # above the chat; it prints under the same lock as the chat itself.
    shown = _safe_display(session.peer or name)
    header = banner.StickyHeader(sys.stdout, session.lock, f"Chat with {shown}", tick=header_tick)
    if header.start():
        session.on_peer_name = lambda chosen: setattr(header, "title", f"Chat with {_safe_display(chosen)}")
    else:
        print(f"{BOLD}{CYAN}  AetherNode — Chat with {shown}{RESET}")
        print(f"  {DIM}Type a message and press Enter. Empty line: refresh. /history: earlier. /file <path>: send a file. /q: quit.{RESET}")
        print(f"  {'─' * 50}")
    if session.refresh():
        session.announce_name()  # after the messages, and never a second wait when the relay is down

    stop = threading.Event()

    def poll():
        while not stop.wait(poll_seconds):
            session.refresh()

    poller = threading.Thread(target=poll, name="aether-chat-poll", daemon=True)
    poller.start()
    try:
        while True:
            try:
                line = input_fn("")
            except (EOFError, KeyboardInterrupt):
                break
            line = line.strip()
            if line in ("/q", "/quit", "/exit"):
                break
            if line == "/history":
                session.history()
                continue
            if line == "/file" or line.startswith("/file "):
                session.send_file(line[5:], typed=line)
                session.refresh()
                continue
            if line:
                session.send(line)
            session.refresh()
    except KeyboardInterrupt:  # Ctrl+C while sending or refreshing
        pass
    finally:
        stop.set()
        poller.join(timeout=5)
        header.stop()
    print(f"  {DIM}Bye.{RESET}\n")


# ─── Command: delete ──────────────────────────────────────────────────────────

def _build_delete_payload(private_key, target_signature: str, day_key: bytes) -> dict:
    """day_key is the key of the day the message was addressed with: the relay
    checks recipient_id == HMAC(day_key, recipient_pubkey) and this signature."""
    payload = {
        "version":          "2",
        "action":           "delete",
        "target_signature": target_signature,
        "recipient_pubkey": pubkey_to_b64(private_key.public_key()),
        "day_key":          base64.b64encode(day_key).decode(),
        "timestamp":        datetime.now(timezone.utc).isoformat(),
    }
    payload["signature"] = sign_payload(payload, private_key)
    return payload


def cmd_delete(private_key, relay_url: str, target_signature: str):
    """Send a signed, recipient-authorized deletion request for one message."""
    print(f"\n{BOLD}{CYAN}  AetherNode — Delete Request{RESET}")
    print(f"  {'─' * 50}")
    print(f"  {YELLOW}! This reveals your permanent public key to the relay and its "
          f"trusted peers, tied to this message — see README § Data Retention.{RESET}")

    # The relay needs the day the message was addressed with; find it by
    # reading our own inbox (the same request a normal fetch sends).
    my_pubkey_der = base64.b64decode(pubkey_to_b64(private_key.public_key()))
    try:
        health = _http_get(f"{relay_url}/health")
        max_ttl_seconds = _validated_max_ttl(health.get("max_ttl_seconds", DEFAULT_MAX_TTL_SECONDS_FALLBACK))
        candidates = _candidate_inbox(my_pubkey_der, derive_inbox_secret(private_key), max_ttl_seconds,
                                      include_tomorrow=_relay_accepts_tomorrow(health, max_ttl_seconds))
        inbox = _http_post(f"{relay_url}/fetch", {"ids": list(candidates)}).get("messages", [])
    except (ConnectionError, ValueError) as exc:
        print(f"\n  {RED}✗ {_safe_display(exc)}{RESET}\n")
        sys.exit(1)
    day_key = next((candidates.get(m.get("recipient_id")) for m in inbox
                    if isinstance(m, dict) and m.get("signature") == target_signature), None)
    if day_key is None:
        print(f"\n  {RED}✗ Message not found in your inbox on this relay{RESET}\n")
        sys.exit(1)
    payload = _build_delete_payload(private_key, target_signature, day_key)

    print(f"  {DIM}Requesting deletion of {target_signature[:24]}...{RESET}", end=" ", flush=True)
    try:
        result = _http_post(f"{relay_url}/delete", payload)
    except ConnectionError as exc:
        print(f"{RED}failed{RESET}")
        print(f"\n  {RED}✗ {_safe_display(exc)}{RESET}\n")
        sys.exit(1)

    status = result.get("status")
    if status == "deleted":
        print(f"{GREEN}done{RESET}")
        print(f"\n  {GREEN}{BOLD}✓ Message deleted and propagating across the mesh{RESET}\n")
    elif status == "delete_requested":
        print(f"{YELLOW}pending{RESET}")
        print(f"\n  {YELLOW}{BOLD}~ Delete request recorded — this relay hasn't seen a matching, "
              f"owned message yet; it will be purged automatically if and when it arrives{RESET}\n")
    else:
        print(f"{RED}unexpected{RESET}")
        print(f"\n  {RED}✗ Unexpected response: {_safe_display(result)}{RESET}\n")
        sys.exit(1)


# ─── Entry Point ──────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="aether",
        description=f"{BOLD}AetherNode{RESET} — Zero-trust decentralized messaging",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
everyday use (one-time setup, then chat by name):
  python client.py relay http://<56charbase32>.onion
  python client.py add bob <BOB_ADDRESS>
  python client.py chat bob

examples:
  python client.py register
  python client.py send http://<56charbase32>.onion <BOB_ADDRESS> "Hello, free world"
  python client.py fetch http://<56charbase32>.onion

  # Two identities on one machine (testing Alice ↔ Bob):
  AETHER_HOME=~/.aether_alice python client.py register
  AETHER_HOME=~/.aether_bob   python client.py register
        """,
    )
    parser.add_argument(
        "--key-passphrase-env", metavar="ENV_VAR", default=None,
        help="Name of an environment variable holding a passphrase to encrypt/decrypt your "
             "identity key at rest (e.g. --key-passphrase-env AETHER_KEY_PASSPHRASE). If the "
             "named variable is unset, you'll be prompted interactively. Omitted by default, "
             "which keeps the original unencrypted key file — see README § Key Storage.")

    sub = parser.add_subparsers(dest="command", metavar="command")

    sub.add_parser(
        "register",
        help="Display your AetherNode address (share it in person, e.g. as a QR code)",
    )

    _socks_parent = argparse.ArgumentParser(add_help=False)
    _socks_parent.add_argument(
        "--socks-host", default=os.environ.get("AETHER_SOCKS_HOST", DEFAULT_SOCKS_HOST),
        help=f"Tor SOCKS5 proxy host (default: {DEFAULT_SOCKS_HOST}, or $AETHER_SOCKS_HOST)")
    _socks_parent.add_argument(
        "--socks-port", type=int, default=_env_int("AETHER_SOCKS_PORT", DEFAULT_SOCKS_PORT),
        help=f"Tor SOCKS5 proxy port (default: {DEFAULT_SOCKS_PORT}, or $AETHER_SOCKS_PORT)")

    p_send = sub.add_parser("send", parents=[_socks_parent], help="Encrypt, sign, and broadcast a message")
    p_send.add_argument("relay",         help="Relay .onion address (e.g. http://<56chars>.onion)")
    p_send.add_argument("recipient_address", help="Recipient's AetherNode address (aether1:...), shared in person")
    p_send.add_argument("message",       help="Plaintext message to send")
    p_send.add_argument("--ttl-seconds", type=int, default=DEFAULT_TTL_SECONDS,
                        help=f"Seconds until the relay purges this message (default: "
                             f"{DEFAULT_TTL_SECONDS}, 7 days). The relay independently enforces "
                             f"its own min/max bounds regardless of this value.")

    p_fetch = sub.add_parser("fetch", parents=[_socks_parent], help="Fetch, verify, and decrypt your inbox")
    p_fetch.add_argument("relay", help="Relay .onion address (e.g. http://<56chars>.onion)")
    p_fetch.add_argument("--delete-after-read", action="store_true",
                        help="Send a deletion request for each message immediately after it is "
                             "successfully verified and decrypted.")

    p_delete = sub.add_parser("delete", parents=[_socks_parent],
                              help="Send a signed deletion request for one message")
    p_delete.add_argument("relay",           help="Relay .onion address (e.g. http://<56chars>.onion)")
    p_delete.add_argument("target_signature", help="The 'signature' field of the message to delete")

    p_add = sub.add_parser("add", help="Save a contact's address under a name")
    p_add.add_argument("name", help="Short name: letters, digits, '_', '-' or '.' (max 32)")
    p_add.add_argument("address", help="The contact's AetherNode address (aether1:...), received in person")
    p_add.add_argument("--replace", action="store_true", help="Replace an existing contact with this name")

    sub.add_parser("contacts", help="List saved contacts and their fingerprints")

    p_relay = sub.add_parser("relay", help="Save the default relay used by chat")
    p_relay.add_argument("relay", help="Relay .onion address (e.g. http://<56chars>.onion)")

    p_chat = sub.add_parser("chat", parents=[_socks_parent], help="Write to a saved contact and see replies")
    p_chat.add_argument("name", help="Name of a saved contact")
    p_chat.add_argument("--relay", default=None, help="Use this relay instead of the saved default")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    global SOCKS_HOST, SOCKS_PORT
    SOCKS_HOST = getattr(args, "socks_host", DEFAULT_SOCKS_HOST)
    SOCKS_PORT = getattr(args, "socks_port", DEFAULT_SOCKS_PORT)

    if args.command == "relay":
        cmd_set_relay(args.relay)
        return

    # Bootstrap identity — generates keys on first launch, silent on subsequent runs
    private_key = load_or_generate_identity(args.key_passphrase_env)

    if args.command in ("register", "chat") and _interactive():
        ensure_name()

    if args.command == "register":
        cmd_register(private_key)
    elif args.command == "send":
        cmd_send(private_key, _require_onion_relay(args.relay), args.recipient_address, args.message, args.ttl_seconds)
    elif args.command == "fetch":
        cmd_fetch(private_key, _require_onion_relay(args.relay), args.delete_after_read)
    elif args.command == "delete":
        cmd_delete(private_key, _require_onion_relay(args.relay), args.target_signature)
    elif args.command == "add":
        cmd_add(private_key, args.name, args.address, args.replace)
    elif args.command == "contacts":
        cmd_contacts(private_key)
    elif args.command == "chat":
        cmd_chat(private_key, args.name, args.relay)


if __name__ == "__main__":
    main()
