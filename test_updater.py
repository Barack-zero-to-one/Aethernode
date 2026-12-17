#!/usr/bin/env python3
"""
Automatic updates of AetherNode.exe: a signed manifest, a download through
Tor only, a pending file checked again before it is installed, the new exe's
own self-test, and a way back if anything fails. No network: GitHub and Tor
are stood in for by functions. Exit code 0 only if every check passes.
"""

import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

FAILURES = []


def check(label, ok):
    print(f"  {'PASS' if ok else 'FAIL'}  {label}")
    if not ok:
        FAILURES.append(label)


def error_of(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except (Exception, SystemExit) as exc:
        return f"{type(exc).__name__}: {exc}"
    return None


try:
    import updater
except ImportError as exc:
    print(f"  FAIL  updater.py exists ({exc})\n\n{'=' * 60}\nFAILED: updater.py is missing")
    sys.exit(1)

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402


def raw_pub(key):
    return base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,
                                                          serialization.PublicFormat.Raw)).decode()


def raw_priv(key):
    return base64.b64encode(key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                              serialization.NoEncryption())).decode()


KEY, OTHER = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
PUB = raw_pub(KEY)
NEW_EXE = b"MZ new AetherNode " + os.urandom(2000)
URL = updater.DOWNLOAD_PREFIX + "v7/AetherNode.exe"


def manifest(version=7, data=NEW_EXE, url=URL, key=KEY):
    return json.dumps(updater.sign_manifest(raw_priv(key), version, hashlib.sha256(data).hexdigest(),
                                            len(data), url)).encode()


work = Path(tempfile.mkdtemp(prefix="aether-update-"))
try:
    # ─── 1. The manifest ─────────────────────────────────────────────────────
    print("\n[1] Only a manifest signed by the project's key is believed")
    check("the published key in updater.py is a valid Ed25519 public key",
          len(base64.b64decode(updater.PUBLIC_KEY_B64)) == 32)
    good = updater.verify_manifest(manifest(), current=6, public_key_b64=PUB)
    check("a correctly signed, newer manifest is accepted",
          good["version"] == 7 and good["size"] == len(NEW_EXE) and good["url"] == URL)
    tampered = json.loads(manifest())
    tampered["size"] += 1
    cases = {
        "one changed field": (json.dumps(tampered).encode(), 6, "update manifest has a bad signature"),
        "another key": (manifest(key=OTHER), 6, "update manifest has a bad signature"),
        "the same version": (manifest(), 7, "update is not newer than this version"),
        "an older version": (manifest(version=5), 6, "update is not newer than this version"),
        "a URL outside the project's releases": (manifest(url="https://evil.example/AetherNode.exe"), 6,
                                                 "update URL is outside the project's releases"),
        "a look-alike URL": (manifest(url=updater.DOWNLOAD_PREFIX.replace("Aethernode", "Aethernode-x") + "v7/a.exe"), 6,
                             "update URL is outside the project's releases"),
        "a size over the cap": (manifest(data=b"x" * (updater.MAX_EXE_BYTES + 1)), 6, "update is too large"),
        "invalid JSON": (b"{not json", 6, "update manifest is not valid JSON"),
        "missing fields": (b'{"version": 7}', 6, "update manifest is incomplete"),
    }
    for label, (raw, current, message) in cases.items():
        err = error_of(updater.verify_manifest, raw, current=current, public_key_b64=PUB)
        check(f"refused: {label} ({err})", err == f"UpdateError: {message}")

    # ─── 2. Download through Tor only ────────────────────────────────────────
    print("\n[2] Download through Tor only")
    import socks
    calls = []

    class Spy:
        def __init__(self, *a, **kw):
            calls.append(("new",))

        def set_proxy(self, kind, host, port, rdns=False):
            calls.append(("proxy", kind, host, port, rdns))

        def settimeout(self, t):
            pass

        def connect(self, address):
            calls.append(("connect", address))
            raise OSError("stop here")

        def close(self):
            pass

    original_socksocket = socks.socksocket
    socks.socksocket = Spy
    try:
        err = error_of(updater.fetch, updater.MANIFEST_URL, 1000, updater.tor_opener("127.0.0.1", 49999))
    finally:
        socks.socksocket = original_socksocket
    check(f"GitHub is reached through Tor's SOCKS5 port, names resolved by Tor ({calls[:2]})",
          ("proxy", socks.SOCKS5, "127.0.0.1", 49999, True) in calls
          and ("connect", ("github.com", 443)) in calls and err is not None)
    guard = updater._GuardedRedirect()
    allowed = "https://objects.githubusercontent.com/github-production-release-asset/x"
    check("a redirect to GitHub's file servers is followed",
          error_of(guard.check_redirect, allowed) is None)
    for bad in ("https://evil.example/AetherNode.exe", "http://objects.githubusercontent.com/x",
                "https://objects.githubusercontent.com.evil.example/x"):
        check(f"a redirect to {bad} is refused",
              error_of(guard.check_redirect, bad) == "UpdateError: update redirected outside GitHub")
    check("an answer larger than announced is cut and refused",
          error_of(updater.read_bounded, __import__("io").BytesIO(b"x" * 11), 10) == "UpdateError: update download is too large")

    # ─── 3. Checking and staging ─────────────────────────────────────────────
    print("\n[3] Check, download and keep aside")
    state = work / "update"
    served = {updater.MANIFEST_URL: manifest(), URL: NEW_EXE}

    def fake_fetch(url, limit):
        if url not in served:
            raise OSError("network down")
        data = served[url]
        if len(data) > limit:
            raise updater.UpdateError("update download is too large")
        return data

    result = updater.check_and_stage(fetch=fake_fetch, state_dir=state, current=6, public_key_b64=PUB)
    check(f"a newer signed version is downloaded and kept aside ({result})",
          result == "staged" and (state / "AetherNode.exe.new").read_bytes() == NEW_EXE
          and (state / "update.json").exists())
    check("the same version is not downloaded twice",
          updater.check_and_stage(fetch=fake_fetch, state_dir=state, current=6, public_key_b64=PUB) == "already staged")
    shutil.rmtree(state)
    served[URL] = NEW_EXE[:-1] + b"!"
    result = updater.check_and_stage(fetch=fake_fetch, state_dir=state, current=6, public_key_b64=PUB)
    check(f"a download that does not match the signed fingerprint is thrown away ({result})",
          result.startswith("refused") and not (state / "AetherNode.exe.new").exists())
    served.clear()
    result = updater.check_and_stage(fetch=fake_fetch, state_dir=state, current=6, public_key_b64=PUB)
    check(f"no network: nothing breaks, nothing is kept ({result})",
          result.startswith("unavailable") and not (state / "AetherNode.exe.new").exists())
    served.update({updater.MANIFEST_URL: manifest(), URL: NEW_EXE})
    check("up to date: nothing is downloaded",
          updater.check_and_stage(fetch=fake_fetch, state_dir=state, current=7, public_key_b64=PUB) == "up to date")

    # ─── 4. Installing at the next start ─────────────────────────────────────
    print("\n[4] Installed at the next start, only if still valid and working")
    app = work / "app"
    app.mkdir()
    exe = app / "AetherNode.exe"
    OLD_EXE = b"MZ old AetherNode"

    def fresh(stage=True):
        exe.write_bytes(OLD_EXE)
        for leftover in (app / "AetherNode.exe.old",):
            leftover.unlink(missing_ok=True)
        shutil.rmtree(state, ignore_errors=True)
        if stage:
            updater.check_and_stage(fetch=fake_fetch, state_dir=state, current=6, public_key_b64=PUB)

    fresh()
    (state / "AetherNode.exe.new").write_bytes(NEW_EXE + b"x")
    v = updater.apply_pending(exe, state_dir=state, current=6, self_test=lambda p: True, public_key_b64=PUB)
    check("a pending file changed after download is not installed, and is deleted",
          v is None and exe.read_bytes() == OLD_EXE and not (state / "AetherNode.exe.new").exists())

    fresh()
    tested = []
    v = updater.apply_pending(exe, state_dir=state, current=6,
                              self_test=lambda p: tested.append(Path(p).read_bytes()) or False, public_key_b64=PUB)
    check("a new exe that fails its own self-test is refused, the old one stays",
          v is None and tested == [NEW_EXE] and exe.read_bytes() == OLD_EXE
          and not (state / "AetherNode.exe.new").exists())

    fresh()
    v = updater.apply_pending(exe, state_dir=state, current=6, self_test=lambda p: True, public_key_b64=PUB)
    check(f"a valid, working update takes the exe's place ({v})",
          v == 7 and exe.read_bytes() == NEW_EXE and (app / "AetherNode.exe.old").read_bytes() == OLD_EXE
          and not (state / "AetherNode.exe.new").exists())
    updater.apply_pending(exe, state_dir=state, current=7, self_test=lambda p: True, public_key_b64=PUB)
    check("the old exe is deleted at the following start", not (app / "AetherNode.exe.old").exists())

    fresh()
    original_replace = os.replace
    moves = []

    def failing_replace(src, dst):
        moves.append((Path(src).name, Path(dst).name))
        if len(moves) == 2:
            raise OSError("disk full")
        return original_replace(src, dst)

    os.replace = failing_replace
    try:
        v = updater.apply_pending(exe, state_dir=state, current=6, self_test=lambda p: True, public_key_b64=PUB)
    finally:
        os.replace = original_replace
    check("if putting the new exe in place fails, the old one is put back",
          v is None and exe.read_bytes() == OLD_EXE and not (app / "AetherNode.exe.old").exists())

    fresh(stage=False)
    check("nothing pending: nothing happens",
          updater.apply_pending(exe, state_dir=state, current=6, self_test=lambda p: True, public_key_b64=PUB) is None
          and exe.read_bytes() == OLD_EXE)

    print("\n[5] Only the built exe updates itself")
    check("run from source, no update is ever applied", updater.on_start(frozen=False) is None)
    check("the version of a build without version.txt is 0", updater.current_version(work / "nowhere") == 0)
    (work / "version.txt").write_text("41\n", encoding="ascii")
    check("the version comes from the build", updater.current_version(work) == 41)

    # ─── 6. Publishing ───────────────────────────────────────────────────────
    print("\n[6] The CI's signing script")
    sys.path.insert(0, str(Path(__file__).resolve().parent / "packaging"))
    import sign_update
    built = work / "dist"
    built.mkdir()
    (built / "AetherNode.exe").write_bytes(NEW_EXE)
    os.environ["AETHER_UPDATE_KEY"] = raw_priv(KEY)
    try:
        out = sign_update.main([str(built / "AetherNode.exe"), "--version", "9"], public_key_b64=PUB)
        mismatch = error_of(sign_update.main, [str(built / "AetherNode.exe"), "--version", "10"],
                            public_key_b64=raw_pub(OTHER))
    finally:
        os.environ.pop("AETHER_UPDATE_KEY", None)
    raw = (built / "update.json").read_bytes()
    m = updater.verify_manifest(raw, current=8, public_key_b64=PUB)
    check("the published manifest is accepted with the project's public key",
          out == 0 and m["version"] == 9 and m["url"] == updater.DOWNLOAD_PREFIX + "v9/AetherNode.exe"
          and m["sha256"] == hashlib.sha256(NEW_EXE).hexdigest())
    check("...and refused with any other key",
          error_of(updater.verify_manifest, raw, current=8, public_key_b64=raw_pub(OTHER))
          == "UpdateError: update manifest has a bad signature")
    check(f"a signing key that the app would not accept stops the publication ({mismatch})",
          mismatch is not None and "Refusing to publish" in mismatch)
    check("no key in the environment: the script refuses to publish",
          error_of(sign_update.main, [str(built / "AetherNode.exe"), "--version", "9"]) is not None)

    # ─── 7. The exe: restart after an update, check once Tor is ready ────────
    print("\n[7] Wired into AetherNode.exe")
    import contextlib
    import io
    import threading
    import client
    import launcher
    calls = []
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = launcher.restart_if_updated(["--host"], on_start=lambda: 7,
                                           call=lambda args, env: calls.append((args, env.get("AETHER_UPDATED"))) or 3)
    check(f"after an update the exe says so and restarts on the new version with the same options ({calls})",
          "Updated to version 7." in out.getvalue() and code == 3
          and calls == [([sys.executable, "--host"], "7")])
    check("no update: nothing restarts",
          launcher.restart_if_updated([], on_start=lambda: None, call=lambda a, env: 1 / 0) is None)
    check("an update step that crashes never stops the app from starting",
          launcher.restart_if_updated([], on_start=lambda: 1 / 0, call=lambda a, env: 1 / 0) is None)
    seen = []
    thread = launcher.start_update_check(4321, check=lambda port: seen.append(port))
    thread.join(2)
    check("the check runs in the background with Tor's port, never blocking the chat",
          thread.daemon and seen == [4321])

    original_key_dir = client._KEY_DIR
    client._KEY_DIR = work / "profile"
    client._KEY_DIR.mkdir()
    try:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            ok = launcher.require_relay(None)
        check("a copy with no relay at all says what to do instead of failing later",
              ok is False and "This copy of AetherNode has no relay address." in out.getvalue())
        onion = "http://" + "a" * 56 + ".onion"
        with contextlib.redirect_stdout(io.StringIO()):
            ok = launcher.require_relay(onion)
        check("a baked-in relay is saved and used", ok is True and client._saved_relay() == onion)
        with contextlib.redirect_stdout(io.StringIO()):
            ok = launcher.require_relay(None)
        check("an updated copy without a relay keeps the one saved in the profile",
              ok is True and client._saved_relay() == onion)
    finally:
        client._KEY_DIR = original_key_dir

    import build_windows
    args = build_windows.build_parser().parse_args(["--version", "12"])
    check("the release build needs no relay address", args.relay is None and args.version == 12)
    bundle = work / "bundle"
    bundle.mkdir()
    build_windows.write_version(bundle, 12)
    check("the build writes its version into the exe", updater.current_version(bundle) == 12)
finally:
    shutil.rmtree(work, ignore_errors=True)

print(f"\n{'=' * 60}")
if FAILURES:
    print(f"FAILED: {len(FAILURES)} check(s) failed")
    sys.exit(1)
print("ALL CHECKS PASSED")
