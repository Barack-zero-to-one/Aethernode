#!/usr/bin/env python3
"""
Write dist/update.json for a built AetherNode.exe: its version, size,
SHA-256 and release URL, signed with the project's Ed25519 key taken from the
AETHER_UPDATE_KEY environment variable (a GitHub Actions secret in CI).

    python packaging/sign_update.py dist/AetherNode.exe --version 42
"""

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import updater  # noqa: E402


def main(argv=None, public_key_b64: str = updater.PUBLIC_KEY_B64) -> int:
    parser = argparse.ArgumentParser(description="Sign the update manifest for AetherNode.exe")
    parser.add_argument("exe", help="The built AetherNode.exe")
    parser.add_argument("--version", type=int, required=True, help="Build number, newer than any before")
    args = parser.parse_args(argv)
    key = os.environ.get("AETHER_UPDATE_KEY", "").strip()
    if not key:
        raise SystemExit("AETHER_UPDATE_KEY is not set: refusing to publish an unsigned update.")
    exe = Path(args.exe)
    data = exe.read_bytes()
    url = f"{updater.DOWNLOAD_PREFIX}v{args.version}/AetherNode.exe"
    manifest = updater.sign_manifest(key, args.version, hashlib.sha256(data).hexdigest(), len(data), url)
    try:  # the key built into the app must accept it, or no installed copy would ever update
        updater.verify_manifest(json.dumps(manifest).encode(), current=args.version - 1, public_key_b64=public_key_b64)
    except updater.UpdateError as exc:
        raise SystemExit(f"Refusing to publish: {exc} (AETHER_UPDATE_KEY does not match updater.PUBLIC_KEY_B64).")
    (exe.parent / "update.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"update.json: version {args.version}, {len(data)} bytes, sha256 {manifest['sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
