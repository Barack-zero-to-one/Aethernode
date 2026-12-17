#!/usr/bin/env python3
"""
Automatic updates of AetherNode.exe.

Every merge into main makes the CI publish a GitHub Release holding the new
exe and update.json: its version, size, SHA-256 and download URL, signed with
the project's Ed25519 key. The exe reads that manifest through its own Tor
(GitHub never sees the user's IP), believes it only if the signature checks
against PUBLIC_KEY_B64 and the version is newer, downloads the exe through
Tor and keeps it aside once its size and SHA-256 match. At the next start,
before Tor, the pending exe is checked again, must pass its own --self-test,
and only then takes the running exe's place; if any step fails, the old exe
stays. The published exe carries no relay address: an updated user keeps the
relay saved in their profile.

Trust rests on the signing key, held as a GitHub Actions secret: whoever
controls the repository's secrets can publish an update.
"""

import base64
import hashlib
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

REPO = "Barack-zero-to-one/Aethernode"
MANIFEST_URL = f"https://github.com/{REPO}/releases/latest/download/update.json"
DOWNLOAD_PREFIX = f"https://github.com/{REPO}/releases/download/"
ALLOWED_HOSTS = {"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}
PUBLIC_KEY_B64 = "+rM5grOp3l1pKUS61I4cpkGNyaARTfz4O07B3k14uyc="
MAX_EXE_BYTES = 60 * 1024 * 1024
MAX_MANIFEST_BYTES = 16 * 1024
_FIELDS = ("version", "sha256", "size", "url")
_TIMEOUT = 120
_SELF_TEST_TIMEOUT = 120


class UpdateError(Exception):
    pass


# ─── The signed manifest ─────────────────────────────────────────────────────

def _signed_bytes(fields: dict) -> bytes:
    return json.dumps({k: fields[k] for k in _FIELDS}, sort_keys=True, separators=(",", ":")).encode()


def sign_manifest(private_key_b64: str, version: int, sha256: str, size: int, url: str) -> dict:
    key = ed25519.Ed25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64))
    fields = {"version": int(version), "sha256": sha256, "size": int(size), "url": url}
    return {**fields, "signature": base64.b64encode(key.sign(_signed_bytes(fields))).decode()}


def verify_manifest(raw: bytes, current: int, public_key_b64: str = PUBLIC_KEY_B64) -> dict:
    """The manifest's fields if it is signed by the project's key and newer
    than `current`. Raises UpdateError with the reason otherwise."""
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise UpdateError("update manifest is not valid JSON") from None
    if not isinstance(data, dict) or not all(k in data for k in (*_FIELDS, "signature")):
        raise UpdateError("update manifest is incomplete")
    try:
        key = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        key.verify(base64.b64decode(str(data["signature"]), validate=True), _signed_bytes(data))
    except (InvalidSignature, ValueError, TypeError):
        raise UpdateError("update manifest has a bad signature") from None
    version, size, sha, url = data["version"], data["size"], data["sha256"], data["url"]
    if type(version) is not int or type(size) is not int or not isinstance(sha, str) \
            or len(sha) != 64 or not isinstance(url, str):
        raise UpdateError("update manifest is incomplete")
    if version <= current:
        raise UpdateError("update is not newer than this version")
    if not url.startswith(DOWNLOAD_PREFIX) or "/../" in url or "?" in url or "#" in url:
        raise UpdateError("update URL is outside the project's releases")
    if not 0 < size <= MAX_EXE_BYTES:
        raise UpdateError("update is too large")
    return {"version": version, "size": size, "sha256": sha, "url": url}


# ─── HTTPS through Tor ───────────────────────────────────────────────────────

class _SocksHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS whose TCP connection goes through Tor's SOCKS5 port; host names
    are resolved by Tor, so nothing leaves this PC outside Tor."""

    def __init__(self, host, socks_host, socks_port, **kwargs):
        kwargs.setdefault("context", ssl.create_default_context())
        super().__init__(host, **kwargs)
        self._socks = (socks_host, socks_port)

    def connect(self):
        import socks  # PySocks, already used by client.py
        sock = socks.socksocket()
        sock.set_proxy(socks.SOCKS5, self._socks[0], self._socks[1], rdns=True)
        sock.settimeout(self.timeout if isinstance(self.timeout, (int, float)) else _TIMEOUT)
        try:
            sock.connect((self.host, self.port))
        except BaseException:
            sock.close()
            raise
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _TorHTTPS(urllib.request.HTTPSHandler):
    def __init__(self, socks_host, socks_port):
        super().__init__()
        self._socks = (socks_host, socks_port)

    def https_open(self, req):
        return self.do_open(lambda host, **kw: _SocksHTTPSConnection(host, *self._socks, **kw), req)


class _NoHTTP(urllib.request.HTTPHandler):
    def http_open(self, req):
        raise UpdateError("update redirected outside GitHub")


class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to GitHub, over HTTPS."""

    def check_redirect(self, url: str) -> None:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or (parts.hostname or "") not in ALLOWED_HOSTS:
            raise UpdateError("update redirected outside GitHub")

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.check_redirect(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def tor_opener(socks_host: str, socks_port: int):
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _TorHTTPS(socks_host, socks_port),
                                       _NoHTTP(), _GuardedRedirect())


def read_bounded(resp, limit: int) -> bytes:
    data = resp.read(limit + 1)
    if len(data) > limit:
        raise UpdateError("update download is too large")
    return data


def fetch(url: str, limit: int, opener) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "AetherNode-updater"})
    with opener.open(req, timeout=_TIMEOUT) as resp:
        return read_bounded(resp, limit)


# ─── Check, keep aside, install ──────────────────────────────────────────────

def state_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    return Path(base) / "AetherNode" / "update"


def current_version(folder=None) -> int:
    folder = Path(folder) if folder is not None else Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    try:
        return int((folder / "version.txt").read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return 0


def check_and_stage(fetch, state_dir: Path, current: int, public_key_b64: str = PUBLIC_KEY_B64,
                    manifest_url: str = MANIFEST_URL) -> str:
    """Look for a newer signed version and keep it aside. Never raises:
    returns "staged", "already staged", "up to date", "refused: …" or
    "unavailable: …"."""
    try:
        raw = fetch(manifest_url, MAX_MANIFEST_BYTES)
        m = verify_manifest(raw, current, public_key_b64)
    except UpdateError as exc:
        return "up to date" if "not newer" in str(exc) else f"refused: {exc}"
    except Exception as exc:
        return f"unavailable: {type(exc).__name__}"
    state_dir = Path(state_dir)
    pending, pending_manifest = state_dir / "AetherNode.exe.new", state_dir / "update.json"
    try:
        if pending.exists() and json.loads(pending_manifest.read_bytes()).get("version") == m["version"]:
            return "already staged"
    except (OSError, ValueError):
        pass
    try:
        data = fetch(m["url"], m["size"])
    except UpdateError as exc:
        return f"refused: {exc}"
    except Exception as exc:
        return f"unavailable: {type(exc).__name__}"
    if len(data) != m["size"] or hashlib.sha256(data).hexdigest() != m["sha256"]:
        return "refused: update does not match its signed fingerprint"
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        tmp = state_dir / "AetherNode.exe.part"
        tmp.write_bytes(data)
        pending_manifest.write_bytes(raw)
        os.replace(tmp, pending)
    except OSError as exc:
        return f"unavailable: {type(exc).__name__}"
    return "staged"


def run_self_test(exe: Path) -> bool:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    try:
        done = subprocess.run([str(exe), "--self-test"], stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=_SELF_TEST_TIMEOUT,
                              creationflags=flags)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0 and "self-test OK" in done.stdout


def _discard(state_dir: Path) -> None:
    for name in ("AetherNode.exe.new", "update.json", "AetherNode.exe.part"):
        try:
            (state_dir / name).unlink()
        except OSError:
            pass


def apply_pending(exe: Path, state_dir: Path, current: int, self_test=run_self_test,
                  public_key_b64: str = PUBLIC_KEY_B64):
    """Install a pending update in place of `exe`. Returns its version, or
    None if there is none or it is refused (the old exe then stays)."""
    exe, state_dir = Path(exe), Path(state_dir)
    old = exe.with_name(exe.name + ".old")
    try:
        old.unlink()
    except OSError:
        pass
    pending = state_dir / "AetherNode.exe.new"
    if not pending.exists():
        return None
    try:
        m = verify_manifest((state_dir / "update.json").read_bytes(), current, public_key_b64)
        data = pending.read_bytes()
    except (UpdateError, OSError):
        _discard(state_dir)
        return None
    if len(data) != m["size"] or hashlib.sha256(data).hexdigest() != m["sha256"] \
            or not self_test(pending):
        _discard(state_dir)
        return None
    beside = exe.with_name(exe.name + ".new")
    try:
        shutil.copyfile(pending, beside)  # same folder as the exe, so the swap below is a rename
        os.replace(exe, old)
    except OSError:
        beside.unlink(missing_ok=True)
        _discard(state_dir)
        return None
    try:
        os.replace(beside, exe)
    except OSError:
        try:
            os.replace(old, exe)
        except OSError:
            pass
        beside.unlink(missing_ok=True)
        _discard(state_dir)
        return None
    _discard(state_dir)
    return m["version"]


def on_start(frozen=None):
    """At the exe's start, before Tor: install a pending update. Returns the
    new version (the caller restarts on it) or None. Source runs never update."""
    frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    if not frozen:
        return None
    return apply_pending(Path(sys.executable), state_dir(), current_version())


def check_in_background(socks_port: int) -> None:
    """Started once Tor is ready; silent, and never stops the chat."""
    if not getattr(sys, "frozen", False):
        return
    opener = tor_opener("127.0.0.1", socks_port)
    try:
        check_and_stage(lambda url, limit: fetch(url, limit, opener), state_dir(), current_version())
    except Exception:
        pass
