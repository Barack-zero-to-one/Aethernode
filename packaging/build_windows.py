#!/usr/bin/env python3
"""
Build AetherNode.exe: one file to send by WhatsApp, with Tor inside.

    pip install -r requirements.txt -r requirements-build.txt
    python packaging/build_windows.py --relay http://<56 characters>.onion

Downloads the official Tor Expert Bundle at a pinned version, refuses it
unless its SHA-256 matches the value below (published by the Tor Project in
sha256sums-signed-build.txt), writes the relay into the build, and produces
dist/AetherNode.exe and dist/AetherNode.zip. Prints the exe's SHA-256 so the
people receiving it can compare it over the phone.
"""

import argparse
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

TOR_VERSION = "16.0.4"
TOR_URL = (f"https://dist.torproject.org/torbrowser/{TOR_VERSION}/"
           f"tor-expert-bundle-windows-x86_64-{TOR_VERSION}.tar.gz")
TOR_SHA256 = "a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9"
# Only these members are taken from the archive, by exact name.
TOR_MEMBERS = {"tor/tor.exe": "tor/tor.exe", "data/geoip": "data/geoip", "data/geoip6": "data/geoip6"}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch_tor(cache: Path) -> bytes:
    archive = cache / Path(TOR_URL).name
    if archive.exists():
        data = archive.read_bytes()
    else:
        print(f"Downloading {TOR_URL}")
        with urllib.request.urlopen(TOR_URL, timeout=120) as response:
            data = response.read()
    got = sha256(data)
    if got != TOR_SHA256:
        archive.unlink(missing_ok=True)
        sys.exit(f"Tor archive SHA-256 mismatch: expected {TOR_SHA256}, got {got}. Refusing to build.")
    cache.mkdir(parents=True, exist_ok=True)
    archive.write_bytes(data)
    return data


def extract_tor(data: bytes, dest: Path) -> None:
    shutil.rmtree(dest, ignore_errors=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for name, target in TOR_MEMBERS.items():
            member = tar.getmember(name)
            if not member.isfile():
                sys.exit(f"{name} is not a regular file in the Tor archive")
            out = dest / target
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(tar.extractfile(member).read())


def write_host_shortcut(dist: Path) -> Path:
    """dist/AetherNode Hote.cmd: a double-click starts the exe in host mode.
    For the person hosting the relay only; it is not put in the zip."""
    path = Path(dist) / "AetherNode Hote.cmd"
    path.write_bytes(b'@echo off\r\n"%~dp0AetherNode.exe" --host\r\n')
    return path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build the one-file Windows AetherNode.exe")
    parser.add_argument("--relay", default=None,
                        help="The relay's address, http://<56 characters>.onion, written into the exe for "
                             "first runs. Left out for the published update, which keeps each user's saved relay.")
    parser.add_argument("--version", type=int, default=0,
                        help="Build number; automatic updates only install a higher one (default: 0)")
    return parser


def write_version(bundle: Path, version: int) -> Path:
    path = Path(bundle) / "version.txt"
    path.write_text(f"{int(version)}\n", encoding="ascii")
    return path


def main() -> int:
    args = build_parser().parse_args()

    import client  # only for the same relay check the app uses
    relay = None
    if args.relay is not None:
        try:
            relay = client.normalize_relay_url(args.relay)
        except ValueError as exc:
            sys.exit(f"Invalid relay: {exc}")

    build = ROOT / "build" / "windows"
    dist = ROOT / "dist"
    bundle = build / "bundle"
    extract_tor(fetch_tor(build / "cache"), bundle)
    relay_file = bundle / "relay.txt"
    if relay:
        relay_file.write_text(relay + "\n", encoding="utf-8")
    else:
        relay_file.unlink(missing_ok=True)
    write_version(bundle, args.version)

    sep = os.pathsep
    subprocess.run([
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--console",
        "--name", "AetherNode",
        "--distpath", str(dist), "--workpath", str(build / "pyinstaller"), "--specpath", str(build),
        "--add-data", f"{bundle / 'tor' / 'tor.exe'}{sep}tor",
        "--add-data", f"{bundle / 'data' / 'geoip'}{sep}data",
        "--add-data", f"{bundle / 'data' / 'geoip6'}{sep}data",
        *(["--add-data", f"{relay_file}{sep}."] if relay else []),
        "--add-data", f"{bundle / 'version.txt'}{sep}.",
        str(ROOT / "launcher.py"),
    ], check=True, cwd=ROOT)

    exe = dist / "AetherNode.exe"
    with zipfile.ZipFile(dist / "AetherNode.zip", "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(exe, "AetherNode.exe")
    print(f"\nBuilt {exe} ({exe.stat().st_size // (1024 * 1024)} MB), version {args.version}, "
          f"for relay {relay or 'none (keeps the relay saved in each profile)'}")
    print(f"Zip   {dist / 'AetherNode.zip'}")
    print(f"Host  {write_host_shortcut(dist)}  (for you only, not in the zip)")
    print(f"SHA-256 of AetherNode.exe: {sha256(exe.read_bytes())}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
