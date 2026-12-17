#!/usr/bin/env python3
"""
AetherNode — double-click entry point of the one-file Windows build.

Starts its own hidden Tor (shipped inside the file), keeps the relay baked
into the build, and walks a first-time user from their name to a chat:
show my code (copied for WhatsApp), paste my friend's code, chat. Nothing
to install, no command to type. Texts are in French, for its first users.
"""

import os
import queue
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import banner
import client
import updater

BOOTSTRAP_TIMEOUT_SECONDS = 180
_BOOTSTRAP_RE = re.compile(r"Bootstrapped (\d+)%")
_STARTED_RE = re.compile(r"Bootstrapped 0%")
_TOR_UNREACHABLE = "Impossible de joindre le réseau Tor. Vérifie ta connexion Internet et relance."
_TOR_STOPPED = "Tor s'est arrêté avant d'être prêt."
_ONION_MISSING = "Tor n'a pas publié l'adresse du relais."
_HOST_TOR_DIED = "Tor s'est arrêté : le relais n'est plus joignable."


class TorError(Exception):
    """Tor could not be started; the message is shown to the user as is."""


# ─── Where things are ────────────────────────────────────────────────────────

def bundle_dir() -> Path:
    """Files shipped inside the one-file build (or next to this script)."""
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


def tor_executable() -> Path:
    return bundle_dir() / "tor" / ("tor.exe" if os.name == "nt" else "tor")


def data_dir(name: str = "tor") -> Path:
    """Tor's data folder, created with its parents (Tor only creates the last level)."""
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    path = Path(base) / "AetherNode" / name
    path.mkdir(parents=True, exist_ok=True)
    return path


def baked_relay():
    """The relay written into the build by packaging/build_windows.py, or None."""
    try:
        raw = (bundle_dir() / "relay.txt").read_text(encoding="utf-8").strip()
        return client.normalize_relay_url(raw)
    except (OSError, ValueError):
        return None


# ─── Embedded Tor ────────────────────────────────────────────────────────────

def free_port() -> int:
    """A free local port for Tor's SOCKS listener, never Tor's usual 9050."""
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port != client.DEFAULT_SOCKS_PORT:
            return port


def tor_args(executable, port: int, data_directory: Path, hidden_service=None) -> list:
    """Command line for a client-only Tor on 127.0.0.1:port. Options go on the
    command line, not in a torrc, so paths with spaces need no quoting.
    hidden_service=(folder, relay_port) also publishes 127.0.0.1:relay_port as
    an onion service on port 80, its key kept in folder (host mode)."""
    args = [str(executable),
            "--ignore-missing-torrc", "-f", str(Path(data_directory) / "torrc"),
            "--SocksPort", f"127.0.0.1:{port}",
            "--DataDirectory", str(data_directory),
            "--ClientOnly", "1",
            "--Log", "notice stdout",
            "__OwningControllerProcess", str(os.getpid())]
    if hidden_service is not None:
        hs_dir, relay_port = hidden_service
        args += ["--HiddenServiceDir", str(hs_dir),
                 "--HiddenServicePort", f"80 127.0.0.1:{int(relay_port)}"]
    geoip = bundle_dir() / "data" / "geoip"
    if geoip.exists():
        args += ["--GeoIPFile", str(geoip), "--GeoIPv6File", str(geoip) + "6"]
    return args


class TorProcess:
    """A Tor child process: start() returns once it is ready, stop() always ends it."""

    def __init__(self, args, timeout: float = BOOTSTRAP_TIMEOUT_SECONDS, out=None, ready=None):
        self.args = list(args)
        self.timeout = timeout
        self.out = out if out is not None else sys.stdout
        self.ready = ready  # a pattern meaning "ready"; default: Bootstrapped 100%
        self.process = None

    def _show(self, percent: int) -> None:
        self.out.write(f"\r  Connexion au réseau Tor… {percent} %   ")
        self.out.flush()

    def start(self):
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        try:
            self.process = subprocess.Popen(
                self.args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace", creationflags=flags)
        except OSError:
            raise TorError(_TOR_STOPPED) from None
        lines = queue.Queue()

        def read():
            for line in self.process.stdout:
                lines.put(line)
            lines.put(None)

        threading.Thread(target=read, daemon=True).start()
        deadline = time.monotonic() + self.timeout
        if self.ready is None:
            self._show(0)
        try:
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TorError(_TOR_UNREACHABLE)
                try:
                    line = lines.get(timeout=min(left, 0.25))
                except queue.Empty:
                    continue
                if line is None:
                    raise TorError(_TOR_STOPPED)
                if self.ready is not None:
                    if self.ready.search(line):
                        return self
                    continue
                match = _BOOTSTRAP_RE.search(line)
                if match:
                    percent = int(match.group(1))
                    self._show(percent)
                    if percent >= 100:
                        self.out.write("\n")
                        self.out.flush()
                        return self
        except BaseException:
            self.stop()
            raise

    def stop(self) -> None:
        process = self.process
        if process is None or process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
        return False


def wait_for_onion(hs_dir, timeout: float = 60.0) -> str:
    """The onion address Tor writes in hs_dir/hostname, as an http:// URL.
    Raises TorError if no valid address appears in time."""
    hostname = Path(hs_dir) / "hostname"
    deadline = time.monotonic() + timeout
    while True:
        try:
            return client.normalize_relay_url(hostname.read_text(encoding="ascii"))
        except (OSError, ValueError, UnicodeDecodeError):
            pass
        if time.monotonic() >= deadline:
            raise TorError(_ONION_MISSING)
        time.sleep(0.1)


# ─── Host mode: this PC is the relay ─────────────────────────────────────────

def run_host(make_tor=None, stop=None) -> int:
    """Run the relay on this PC and publish it through Tor until stop is set,
    Ctrl+C, or Tor ends. Returns 0 on a normal stop, 1 if Tor died."""
    import host  # only the host window needs the relay code

    make_tor = make_tor or (lambda args: TorProcess(args))
    stop = stop or threading.Event()
    relay_dir = data_dir("relay")
    lock = host.single_instance(relay_dir / "host.lock")
    hosted = tor = None
    try:
        hosted = host.start_relay(str(relay_dir / "relay.db"))
        hs_dir = relay_dir / "hs"
        socks_port = free_port()
        tor = make_tor(tor_args(tor_executable(), socks_port, data_dir("tor-host"),
                                hidden_service=(hs_dir, hosted.port)))
        tor.start()
        start_update_check(socks_port)
        url = wait_for_onion(hs_dir)
        print(f"\n  {client.GREEN}✓ Relais en ligne : {url}{client.RESET}")
        print("\n  Pour fabriquer le fichier de ton ami, avec cette adresse :")
        print(f"    python packaging/build_windows.py --relay {url}")
        print(f"\n  {client.YELLOW}Garde cette fenêtre ouverte : si elle se ferme, "
              f"plus personne ne peut envoyer ni recevoir.{client.RESET}", flush=True)
        ensure_relay(url)
        while not stop.wait(0.5):
            if tor.process is None or tor.process.poll() is not None:
                print(f"\n  {client.RED}✗ {_HOST_TOR_DIED}{client.RESET}")
                return 1
        return 0
    finally:
        if tor is not None:
            tor.stop()
        if hosted is not None:
            hosted.stop()
        lock.close()


def _host_main() -> int:
    print(f"\n  {client.BOLD}{client.CYAN}AetherNode : hôte du relais{client.RESET}\n")
    try:
        return run_host()
    except KeyboardInterrupt:
        print("\n  Relais arrêté.")
        return 0
    except Exception as exc:  # TorError, HostError, a port or disk problem
        print(f"\n\n  {client.RED}✗ {client._safe_display(exc)}{client.RESET}")
        _pause()
        return 1


# ─── First run and chat ──────────────────────────────────────────────────────

def restart_if_updated(argv, on_start=None, call=None):
    """Install a pending signed update and run the new exe in this same
    window; returns its exit code, or None when there was nothing to install.
    A failure here never stops the app from starting."""
    on_start = on_start or updater.on_start
    call = call or (lambda args, env: subprocess.call(args, env=env))
    try:
        version = on_start()
    except Exception:
        return None
    if not version:
        return None
    print(f"\n  {client.GREEN}✓ Updated to version {version}.{client.RESET}", flush=True)
    env = dict(os.environ, AETHER_UPDATED=str(version))
    return call([sys.executable, *argv], env)


def start_update_check(socks_port: int, check=None) -> threading.Thread:
    """Look for a signed update through Tor, in the background."""
    thread = threading.Thread(target=check or updater.check_in_background, args=(socks_port,),
                              daemon=True, name="aether-update-check")
    thread.start()
    return thread


def require_relay(url) -> bool:
    """Save the baked-in relay unless one is set; False, with what to do, if
    there is no relay at all (an update never carries one)."""
    ensure_relay(url)
    if client._saved_relay() is not None:
        return True
    print(f"\n  {client.RED}✗ This copy of AetherNode has no relay address.{client.RESET}"
          f"\n  Ask the person who gave it to you for the file they built for their relay.")
    return False


def ensure_relay(url) -> None:
    """Save the baked-in relay, unless one is already set."""
    if url and client._saved_relay() is None:
        client.cmd_set_relay(url)


def copy_to_clipboard(text: str) -> bool:
    if os.name != "nt":
        return False
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    result = subprocess.run(["clip"], input=text.encode("utf-16-le"), creationflags=flags,
                            timeout=5, check=False)
    return result.returncode == 0


def show_my_code(private_key, clipboard=copy_to_clipboard) -> None:
    address = client.my_address(private_key)
    G, B, D, R = client.GREEN, client.BOLD, client.DIM, client.RESET
    print(f"\n  {B}Ton code, à envoyer par WhatsApp à ton ami :{R}\n")
    print(f"  {G}{address}{R}\n")
    try:
        copied = bool(clipboard(address))
    except Exception:
        copied = False
    if copied:
        print(f"  {G}✓ Copié : ouvre WhatsApp et colle-le dans la discussion avec ton ami.{R}")
    else:
        print(f"  {D}Sélectionne le code ci-dessus et copie-le pour l'envoyer par WhatsApp.{R}")
    print(f"  {D}Empreinte : {client.address_fingerprint(address)}"
          f"  (comparez-la au téléphone : elle doit être la même chez vous deux){R}\n")


def add_friend(private_key, input_fn=input):
    """Ask for a friend's code and first name until both are valid; the name, or None."""
    Y, RED, R = client.YELLOW, client.RED, client.RESET
    mine = client.my_address(private_key)
    while True:
        code = input_fn("  Colle le code de ton ami puis appuie sur Entrée : ").strip()
        if not code:
            continue
        if code == mine:
            print(f"  {RED}✗ C'est ton propre code : colle celui de ton ami.{R}")
            continue
        try:
            client.parse_address(code)
        except ValueError as exc:
            print(f"  {RED}✗ Ce code n'est pas valide ({client._safe_display(exc)}). "
                  f"Recopie-le en entier depuis WhatsApp.{R}")
            continue
        break
    contacts = client.load_contacts()
    while True:
        name = input_fn("  Son prénom : ").strip()
        if not client._CONTACT_NAME_RE.match(name):
            print(f"  {Y}Le prénom doit faire 1 à 32 caractères : lettres sans accent, chiffres, "
                  f"'_', '-' ou '.' (sans espace).{R}")
            continue
        if name in contacts:
            print(f"  {Y}Tu as déjà un contact nommé {name} : choisis un autre nom.{R}")
            continue
        break
    try:
        client.cmd_add(private_key, name, code)
    except SystemExit:
        return None
    return name


def choose_contact(private_key, contacts: dict, input_fn=input, clipboard=copy_to_clipboard):
    names = sorted(contacts)
    while True:
        print(f"\n  {client.BOLD}Avec qui veux-tu causer ?{client.RESET}")
        for i, name in enumerate(names, 1):
            print(f"    {i}. {name}")
        print(f"    a. Ajouter un ami")
        print(f"    c. Voir mon code")
        answer = input_fn("  Ton choix : ").strip().lower()
        if answer.isdigit() and 1 <= int(answer) <= len(names):
            return names[int(answer) - 1]
        if answer == "a":
            show_my_code(private_key, clipboard)
            added = add_friend(private_key, input_fn)
            if added:
                return added
        elif answer == "c":
            show_my_code(private_key, clipboard)


def run(private_key, input_fn=input, chat=None, clipboard=copy_to_clipboard) -> None:
    """Name, then my code and my friend's code the first time, then the chat."""
    chat = chat or client.cmd_chat
    client.ensure_name(input_fn)
    contacts = client.load_contacts()
    try:
        if not contacts:
            show_my_code(private_key, clipboard)
            name = add_friend(private_key, input_fn)
            if not name:
                return
        elif len(contacts) == 1:
            name = next(iter(contacts))
        else:
            name = choose_contact(private_key, contacts, input_fn, clipboard)
    except EOFError:
        return
    chat(private_key, name, input_fn=input_fn)


# ─── Entry point ─────────────────────────────────────────────────────────────

def _pause() -> None:
    try:
        input("\n  Appuie sur Entrée pour fermer. ")
    except (EOFError, KeyboardInterrupt):
        pass


def self_test() -> int:
    """Build check: the embedded Tor starts and reads its configuration (network off)."""
    exe = tor_executable()
    if not exe.exists():
        print(f"self-test FAILED: no Tor at {exe}")
        return 1
    relay = baked_relay()
    print(f"relay: {relay or 'none baked in'}")
    port = free_port()
    args = tor_args(exe, port, data_dir("tor-selftest")) + ["--DisableNetwork", "1"]
    try:
        with TorProcess(args, timeout=60, out=sys.stdout, ready=_STARTED_RE):
            print(f"tor started (network off) on 127.0.0.1:{port}")
    except TorError as exc:
        print(f"self-test FAILED: {exc}")
        return 1
    print("self-test OK")
    return 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    banner.enable_ansi(sys.stdout)
    if "--self-test" in argv:
        return self_test()
    restarted = restart_if_updated(argv)
    if restarted is not None:
        return restarted
    if "--host" in argv:
        return _host_main()
    tor = None
    try:
        print(f"\n  {client.BOLD}{client.CYAN}AetherNode{client.RESET}\n")
        port = free_port()
        tor = TorProcess(tor_args(tor_executable(), port, data_dir()))
        tor.start()
        client.SOCKS_HOST, client.SOCKS_PORT = "127.0.0.1", port
        start_update_check(port)
        if not require_relay(baked_relay()):
            _pause()
            return 1
        private_key = client.load_or_generate_identity()
        run(private_key)
        return 0
    except TorError as exc:
        print(f"\n\n  {client.RED}✗ {exc}{client.RESET}")
        _pause()
        return 1
    except KeyboardInterrupt:
        return 0
    except SystemExit as exc:
        if exc.code not in (0, None):
            _pause()
        return exc.code if isinstance(exc.code, int) else 1
    except Exception as exc:
        print(f"\n  {client.RED}✗ Erreur inattendue : {client._safe_display(exc)}{client.RESET}")
        _pause()
        return 1
    finally:
        if tor is not None:
            tor.stop()


if __name__ == "__main__":
    sys.exit(main())
