#!/usr/bin/env python3
"""
Host mode: the relay runs on the user's own PC, listening on 127.0.0.1 only,
and Tor publishes it as an onion service. Real HTTP over loopback, a real
SQLite file, a fake Tor that behaves like the real one, and a load
simulation with its memory peak. Exit code 0 only if every check passes.
"""

import contextlib
import io
import os
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import tracemalloc
import urllib.request
import http.client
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
    except Exception as exc:
        return f"{type(exc).__name__}: {exc}"
    return None


import client  # noqa: E402
import launcher  # noqa: E402
import relay  # noqa: E402

try:
    import host
except ImportError as exc:
    print(f"  FAIL  host.py exists ({exc})")
    print(f"\n{'=' * 60}\nFAILED: host.py is missing")
    sys.exit(1)

ONION = "http://" + "a" * 56 + ".onion"
work = Path(tempfile.mkdtemp(prefix="aether-host-"))
original_key_dir = client._KEY_DIR
original_opener = client._get_opener
original_localappdata = os.environ.get("LOCALAPPDATA")
original_ttl = (relay._MIN_TTL_SECONDS, relay._MAX_TTL_SECONDS, relay._MAX_FETCH_IDS)


def route_onion_to(port):
    """The real client, with its .onion traffic sent to the host relay on loopback."""
    class Local(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(lambda h, **kw: http.client.HTTPConnection("127.0.0.1", port, **kw), req)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Local)
    client._get_opener = lambda: opener


def closed_at_once(port, wait=3.0):
    """True if the relay closes a new connection without answering."""
    with socket.create_connection(("127.0.0.1", port), timeout=wait) as s:
        try:
            return s.recv(1) == b""
        except (socket.timeout, ConnectionResetError):
            return False


def threads_back_to(target, timeout=3.0):
    """Thread count once finished connection threads have ended (or after timeout)."""
    deadline = time.monotonic() + timeout
    while threading.active_count() > target and time.monotonic() < deadline:
        time.sleep(0.05)
    return threading.active_count()


def identity():
    from cryptography.hazmat.primitives.asymmetric import rsa
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


try:
    os.environ["LOCALAPPDATA"] = str(work / "appdata")
    client._KEY_DIR = work / "profile"
    client._KEY_DIR.mkdir()
    base_threads = threading.active_count()

    # ─── 1. Listening: loopback only ─────────────────────────────────────────
    print("\n[1] The host relay listens on 127.0.0.1 only")
    for address in ("0.0.0.0", "192.168.1.5", "", "localhost", "::1"):
        err = error_of(host.LoopbackRelayServer, (address, 0), relay.RelayHandler)
        check(f"{address or 'an empty address'} is refused with the exact message",
              err == "ValueError: Le relais hôte n'écoute que sur 127.0.0.1.")
    check("a non-tuple address is refused too",
          error_of(host.LoopbackRelayServer, "127.0.0.1", relay.RelayHandler)
          == "ValueError: Le relais hôte n'écoute que sur 127.0.0.1.")

    hosted = host.start_relay(str(work / "relay.db"))
    try:
        port = hosted.port
        check("it listens on 127.0.0.1 with a real port", hosted.server.server_address == ("127.0.0.1", port) and port > 0)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as thief:
            check("no other program can bind the same port while it runs",
                  error_of(thief.bind, ("127.0.0.1", port)) is not None)

        # ─── 2. Real traffic ─────────────────────────────────────────────────
        print("\n[2] A real message goes through the host relay")
        route_onion_to(port)
        health = client._http_get(f"{ONION}/health")
        check("/health announces 7 days and the matching fetch window",
              health.get("max_ttl_seconds") == 7 * 86400 and health.get("max_fetch_ids") == 10)
        alice, bob = identity(), identity()
        payload = client.build_message_payload(alice, client.my_address(bob), "bonjour de Garoua", sender_name="Ali")
        client._http_post(f"{ONION}/publish", payload)
        messages, _ = client._fetch_inbox(bob, ONION)
        text = client.unwrap_text(client.decrypt_message(messages[0], bob)) if len(messages) == 1 else None
        check(f"bob reads, verifies and decrypts it ({text})", text == ("bonjour de Garoua", "Ali"))
        check("alice's inbox stays empty", client._fetch_inbox(alice, ONION)[0] == [])

        # ─── 3. Memory and limits ────────────────────────────────────────────
        print("\n[3] Memory and limits for a personal PC")
        cache = hosted.db.execute("PRAGMA cache_size").fetchone()[0]
        check(f"the SQLite cache is capped at 2 MB ({cache})", cache == -2048)
        check("forensic settings of the real relay are kept",
              hosted.db.execute("PRAGMA secure_delete").fetchone()[0] == 1
              and hosted.db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "truncate")
        check("quota per inbox and per day: 300 messages, 4 MB",
              (hosted.server.recipient_quota_max_messages, hosted.server.recipient_quota_max_bytes)
              == (300, 4 * 1024 * 1024))
        check("publish limits of the real relay: 60 a minute, 10 per sender",
              (hosted.server.client_publish_limiter._global.capacity,
               hosted.server.client_publish_limiter._per_identity_capacity) == (60, 10))
        check("no relay-to-relay gossip", hosted.server.gossip_ctx is None)
        sent = [client._http_post(f"{ONION}/publish", client.build_message_payload(alice, client.my_address(bob), f"m{i}"))
                for i in range(9)]
        err = error_of(client._http_post, f"{ONION}/publish", client.build_message_payload(alice, client.my_address(bob), "m10"))
        check(f"the 11th message in a minute from one sender gets 429 ({err})", err is not None and "HTTP 429" in err)

        held = [socket.create_connection(("127.0.0.1", port)) for _ in range(16)]
        time.sleep(0.3)
        check("with 16 connections held open, the 17th is closed at once", closed_at_once(port))
        for s in held:
            s.close()
        time.sleep(0.5)
        check("once they are released, the relay answers again",
              client._http_get(f"{ONION}/health").get("status") == "alive")
    finally:
        hosted.stop()
    check("stop closes the port", error_of(socket.create_connection, ("127.0.0.1", port), timeout=1) is not None)
    check("stop closes the database", error_of(hosted.db.execute, "SELECT 1") is not None)
    check("stop restores the relay module's TTL settings",
          (relay._MIN_TTL_SECONDS, relay._MAX_TTL_SECONDS, relay._MAX_FETCH_IDS) == original_ttl)
    left = threads_back_to(base_threads)
    check(f"no thread is left behind ({left} vs {base_threads})", left == base_threads)
    check("stop can be called twice", error_of(hosted.stop) is None)

    print("\n[4] Small quota and idle connections")
    small = host.start_relay(str(work / "small.db"), quota_messages=2, idle_timeout=1.0)
    try:
        route_onion_to(small.port)
        carol, dan = identity(), identity()
        for i in range(2):
            client._http_post(f"{ONION}/publish", client.build_message_payload(carol, client.my_address(dan), f"q{i}"))
        err = error_of(client._http_post, f"{ONION}/publish", client.build_message_payload(carol, client.my_address(dan), "q2"))
        check(f"over the inbox quota the relay answers 429 ({err})", err is not None and "HTTP 429" in err and "quota" in err)
        idle = socket.create_connection(("127.0.0.1", small.port))
        idle.settimeout(5)
        started = time.monotonic()
        try:
            closed = idle.recv(1) == b""
        except (socket.timeout, ConnectionResetError):
            closed = False
        took = time.monotonic() - started
        idle.close()
        check(f"a silent connection is dropped after its idle time ({took:.1f} s)", closed and took < 4)
    finally:
        small.stop()

    # ─── 5. One host per PC ──────────────────────────────────────────────────
    print("\n[5] Only one host at a time")
    lock_path = work / "host.lock"
    first = host.single_instance(lock_path)
    check("a second host on the same PC is refused with the exact message",
          error_of(host.single_instance, lock_path) == "HostError: Le mode hôte tourne déjà sur ce PC.")
    first.close()
    second = error_of(lambda: host.single_instance(lock_path).close())
    check("once the first one is closed, the host can start again", second is None)

    # ─── 6. Tor options and the onion address ────────────────────────────────
    print("\n[6] Tor publishes the relay")
    hs_dir = work / "Mon PC" / "hs"
    args = launcher.tor_args("tor.exe", 9999, work / "tor-host", hidden_service=(hs_dir, 4321))
    check("Tor gets the onion service folder, even with a space in the path",
          args[args.index("--HiddenServiceDir") + 1] == str(hs_dir))
    check("the onion port 80 goes to the relay on 127.0.0.1 only",
          args[args.index("--HiddenServicePort") + 1] == "80 127.0.0.1:4321")
    plain = launcher.tor_args("tor.exe", 9999, work / "tor")
    check("the chat's Tor has no onion service", "--HiddenServiceDir" not in plain and "--HiddenServicePort" not in plain)
    check("the host's Tor folder is not the chat's",
          launcher.data_dir("tor-host") != launcher.data_dir() and launcher.data_dir("tor-host").is_dir())

    hs_dir.mkdir(parents=True)
    later = threading.Timer(0.6, lambda: (hs_dir / "hostname").write_text("a" * 56 + ".onion\n", encoding="ascii"))
    later.start()
    found = launcher.wait_for_onion(hs_dir, timeout=5)
    later.join()
    check(f"the address is read when Tor writes it a moment later ({found})", found == ONION)
    check("the same folder gives the same address again", launcher.wait_for_onion(hs_dir, timeout=1) == ONION)
    empty = work / "empty-hs"
    empty.mkdir()
    started = time.monotonic()
    err = error_of(launcher.wait_for_onion, empty, timeout=1)
    check("no address in time: exact message, no endless wait",
          err == "TorError: Tor n'a pas publié l'adresse du relais." and time.monotonic() - started < 3)
    (empty / "hostname").write_text("example.com\n", encoding="ascii")
    check("an address that is not an onion is refused",
          error_of(launcher.wait_for_onion, empty, timeout=1) == "TorError: Tor n'a pas publié l'adresse du relais.")

    # ─── 7. The whole host flow, with a fake Tor ─────────────────────────────
    print("\n[7] AetherNode --host from start to stop")
    fake = work / "fake_tor.py"
    fake.write_text(
        "import sys, time, pathlib\n"
        "a = sys.argv\n"
        "hs = pathlib.Path(a[a.index('--HiddenServiceDir') + 1])\n"
        "hs.mkdir(parents=True, exist_ok=True)\n"
        "if not (hs / 'hostname').exists():\n"
        "    (hs / 'hostname').write_text('b' * 56 + '.onion\\n')\n"
        "(hs.parent / 'tor_args.txt').write_text('\\n'.join(a))\n"
        "print('[notice] Bootstrapped 100% (done): Done', flush=True)\n"
        "time.sleep(60)\n", encoding="utf-8")
    seen = []

    def fake_tor(args, **kw):
        seen.append(args)
        return launcher.TorProcess([sys.executable, "-u", str(fake)] + list(args[1:]), timeout=20, out=io.StringIO())

    def run_host_until(stop_after, **kw):
        stop = threading.Event()
        timer = threading.Timer(stop_after, stop.set)
        timer.start()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = launcher.run_host(make_tor=fake_tor, stop=stop, **kw)
        timer.join()
        return code, out.getvalue()

    before = threading.active_count()
    code, out = run_host_until(1.5)
    onion_b = "http://" + "b" * 56 + ".onion"
    check(f"it shows the relay's address ({code})", code == 0 and f"Relais en ligne : {onion_b}" in out)
    check("it shows the command to build the friend's file",
          f"python packaging/build_windows.py --relay {onion_b}" in out)
    check("it asks to keep the window open", "Garde cette fenêtre ouverte" in out)
    check("its own profile now uses that relay", client._saved_relay() == onion_b)
    tor_line = Path(seen[0][seen[0].index("--HiddenServiceDir") + 1])
    check("the onion key is kept in the host's relay folder",
          tor_line == launcher.data_dir("relay") / "hs")
    relay_port = int(seen[0][seen[0].index("--HiddenServicePort") + 1].rsplit(":", 1)[1])
    check("the relay is closed after the host stops",
          error_of(socket.create_connection, ("127.0.0.1", relay_port), timeout=1) is not None)
    left = threads_back_to(before)
    check(f"no thread left after stopping ({left} vs {before})", left <= before)
    check("the lock is released after stopping", error_of(lambda: host.single_instance(launcher.data_dir("relay") / "host.lock").close()) is None)

    other = "http://" + "c" * 56 + ".onion"

    with contextlib.redirect_stdout(io.StringIO()):
        client.cmd_set_relay(other)
    code, out = run_host_until(1.5)
    check("a relay already chosen in the profile is not replaced", code == 0 and client._saved_relay() == other)
    check("the address stays the same after a restart", f"Relais en ligne : {onion_b}" in out)

    dying = work / "dying_tor.py"
    dying.write_text(fake.read_text(encoding="utf-8").replace("time.sleep(60)", "time.sleep(0.5)"), encoding="utf-8")

    def dying_tor(args, **kw):
        return launcher.TorProcess([sys.executable, "-u", str(dying)] + list(args[1:]), timeout=20, out=io.StringIO())

    stop = threading.Event()
    guard = threading.Timer(10, stop.set)  # only if run_host never notices Tor died
    guard.start()
    out = io.StringIO()
    started = time.monotonic()
    with contextlib.redirect_stdout(out):
        code = launcher.run_host(make_tor=dying_tor, stop=stop)
    guard.cancel()
    guard.join()
    check(f"if Tor stops, the host says so and ends ({code})",
          code == 1 and "Tor s'est arrêté : le relais n'est plus joignable." in out.getvalue()
          and time.monotonic() - started < 8)

    print("\n[7b] The host shortcut stays with the builder")
    sys.path.insert(0, str(Path(__file__).resolve().parent / "packaging"))
    import build_windows
    dist = work / "dist"
    dist.mkdir()
    shortcut = build_windows.write_host_shortcut(dist)
    body = shortcut.read_bytes()
    check("a double-click file starts the exe in host mode",
          shortcut.name == "AetherNode Hote.cmd" and b'"%~dp0AetherNode.exe" --host' in body)
    check("it is plain ASCII with Windows line ends (cmd.exe reads it as is)",
          body.isascii() and b"\r\n" in body and b"\n" not in body.replace(b"\r\n", b""))

    # ─── 8. Load simulation ──────────────────────────────────────────────────
    print("\n[8] Simulation: 3 people, 300 messages, a burst of 100 connections")
    tracemalloc.start()
    sim = host.start_relay(str(work / "sim.db"), publish_per_minute=100000, publish_per_sender=100000,
                           quota_messages=1000)
    peak_threads = [threading.active_count()]
    sampling = threading.Event()

    def sample():
        while not sampling.is_set():
            peak_threads[0] = max(peak_threads[0], threading.active_count())
            time.sleep(0.005)

    sampler = threading.Thread(target=sample)
    try:
        route_onion_to(sim.port)
        people = [identity() for _ in range(3)]
        addresses = [client.my_address(p) for p in people]
        expected = {i: set() for i in range(3)}
        start_threads = threading.active_count()
        sampler.start()

        def burst():
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", sim.port), timeout=2).close()
                except OSError:
                    pass

        burster = threading.Thread(target=burst)
        burster.start()
        t0 = time.monotonic()
        for n in range(300):
            src, dst = n % 3, (n + 1 + n // 3) % 3
            if dst == src:
                dst = (dst + 1) % 3
            text = f"message {n}"
            client._http_post(f"{ONION}/publish", client.build_message_payload(people[src], addresses[dst], text))
            expected[dst].add(text)
        burster.join()
        sent_in = time.monotonic() - t0
        got = {}
        for i, p in enumerate(people):
            msgs, _ = client._fetch_inbox(p, ONION)
            got[i] = [client.unwrap_text(client.decrypt_message(m, p))[0] for m in msgs]
        sampling.set()
        sampler.join()
        _, peak = tracemalloc.get_traced_memory()
        print(f"        300 messages in {sent_in:.1f} s, peak Python memory {peak / 1e6:.1f} MB, "
              f"peak threads {peak_threads[0]} (start {start_threads})")
        check("every message arrives exactly once, to the right person",
              all(sorted(got[i]) == sorted(expected[i]) and len(got[i]) == len(set(got[i])) for i in range(3))
              and sum(len(v) for v in got.values()) == 300)
        check("the relay stays available after the burst",
              client._http_get(f"{ONION}/health").get("status") == "alive")
        check("threads never go past the 16-connection cap plus a small margin",
              peak_threads[0] <= start_threads + 16 + 4)
        check(f"peak Python memory stays under 40 MB ({peak / 1e6:.1f} MB)", peak < 40e6)
        rows = sqlite3.connect(str(work / "sim.db")).execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        check("the database holds the 300 messages, no more", rows == 300)
    finally:
        sampling.set()
        sim.stop()
        tracemalloc.stop()
    left = threads_back_to(base_threads)
    check(f"after the simulation, threads are back to the start ({left} vs {base_threads})", left == base_threads)

    # ─── 9. A 1 MB image through the host relay, real rate limits ───────────
    print("\n[9] A 1 MB image from one person to another through the host relay")
    tracemalloc.start()
    files = host.start_relay(str(work / "files.db"))
    try:
        route_onion_to(files.port)
        sender, receiver = identity(), identity()
        homes = {"sender": work / "sender", "receiver": work / "receiver"}
        for home in homes.values():
            home.mkdir()
        image = work / "photo.jpg"
        image_bytes = os.urandom(client.MAX_FILE_BYTES)
        image.write_bytes(image_bytes)
        client._KEY_DIR = homes["sender"]
        out = io.StringIO()
        started = time.monotonic()
        with contextlib.redirect_stdout(out):
            client._ChatSession(sender, ONION, "ami", client.my_address(receiver)).send_file(str(image))
        took = time.monotonic() - started
        client._KEY_DIR = homes["receiver"]
        os.environ["AETHER_DOWNLOADS"] = str(work / "Downloads")
        with contextlib.redirect_stdout(io.StringIO()):
            client._ChatSession(receiver, ONION, "ami", client.my_address(sender)).refresh()
        _, peak = tracemalloc.get_traced_memory()
        saved = work / "Downloads" / "photo.jpg"
        print(f"        sent in {took:.0f} s with the relay's real limit of 10 messages a minute per sender, "
              f"peak Python memory {peak / 1e6:.1f} MB")
        check(f"the sender is told it was sent ({out.getvalue().strip()[-60:]})", "📎 photo.jpg (1024 KB) sent" in out.getvalue())
        check("the receiver gets the same 1 MB, byte for byte", saved.exists() and saved.read_bytes() == image_bytes)
        check("the relay's rate limit slowed the parts down instead of losing any",
              took >= 60 and len(list((work / "Downloads").iterdir())) == 1)
        check(f"peak Python memory stays under 40 MB ({peak / 1e6:.1f} MB)", peak < 40e6)
    finally:
        files.stop()
        tracemalloc.stop()
        os.environ.pop("AETHER_DOWNLOADS", None)
finally:
    client._KEY_DIR = original_key_dir
    client._get_opener = original_opener
    if original_localappdata is None:
        os.environ.pop("LOCALAPPDATA", None)
    else:
        os.environ["LOCALAPPDATA"] = original_localappdata
    shutil.rmtree(work, ignore_errors=True)

print(f"\n{'=' * 60}")
if FAILURES:
    print(f"FAILED: {len(FAILURES)} check(s) failed")
    sys.exit(1)
print("ALL CHECKS PASSED")
