#!/usr/bin/env python3
"""
Offline bitcoin wallet (signet only): official vectors, a signed offline
payment checked by its recipient, and every refusal with its exact message.
Runs without any network. Exit code 0 only if every check passes.
"""

import contextlib
import io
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


def refused(fn, *args, **kwargs):
    """The WalletError message, or None if fn did not refuse."""
    try:
        fn(*args, **kwargs)
    except wallet.WalletError as exc:
        return str(exc)
    return None


ABANDON = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
INVALID = " ".join(["abandon"] * 12)  # bad checksum
MAINNET = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"

try:
    import client
    import wallet
except ImportError as exc:
    print(f"  FAIL  wallet module exists ({exc})")
    sys.exit(1)

homes = {}
original_key_dir = client._KEY_DIR


def as_user(who):
    if who not in homes:
        homes[who] = Path(tempfile.mkdtemp(prefix=f"aether-wallet-{who}-"))
    client._KEY_DIR = homes[who]


def fake_utxos(addresses, value, start=1):
    return [{"txid": f"{i:064x}", "vout": 0, "value": value, "address": a}
            for i, a in enumerate(addresses, start)]


try:
    print("\n[1] Official vectors (BIP39 / BIP84, signet)")
    as_user("alice")
    wallet.restore(ABANDON)
    data = wallet.load()
    check("BIP84 first receive address on signet (m/84'/1'/0'/0/0)",
          wallet.address_at(data, 0, 0) == "tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl")
    check("BIP84 first change address on signet (m/84'/1'/0'/1/0)",
          wallet.address_at(data, 1, 0) == "tb1q9u62588spffmq4dzjxsr5l297znf3z6j5p2688")
    check("the wallet is on signet only", data["network"] == "signet")

    print("\n[2] Wallet file and refusals")
    check("an existing wallet is never replaced",
          refused(wallet.create) == "Un portefeuille existe déjà : il n'est jamais remplacé.")
    as_user("nobody")
    check("no wallet yet gives the exact message",
          refused(wallet.load) == "Aucun portefeuille. Crée-le avec : python wallet.py create")
    check("an invalid recovery phrase is refused",
          refused(wallet.restore, INVALID) == "Phrase de secours invalide (12 mots attendus, vérifie l'orthographe).")
    words = wallet.create()
    check("create returns 12 valid words", len(words.split()) == 12)
    raw = (homes["nobody"] / "wallet.json").read_text(encoding="utf-8")
    check("the phrase is kept only in wallet.json", words in raw)
    if os.name == "posix":
        check("wallet.json is owner-only", (homes["nobody"] / "wallet.json").stat().st_mode & 0o777 == 0o600)

    print("\n[3] Addresses")
    as_user("bob")
    wallet.create()
    bob_addr = wallet.new_address()
    check("a new receive address is a signet address", bob_addr.startswith("tb1q"))
    check("the next one is different", wallet.new_address() != bob_addr)
    for addr, message in ((MAINNET, "Adresse du réseau principal refusée : ce portefeuille n'utilise que "
                                     "signet (bitcoins de test)."),
                          ("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "Adresse du réseau principal refusée : ce "
                                                                 "portefeuille n'utilise que signet (bitcoins de test)."),
                          ("tb1qnotanaddress", "Adresse invalide."),
                          ("", "Adresse invalide."),
                          ("tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkm", "Adresse invalide.")):
        check(f"address {addr!r} refused: {message}", refused(wallet.parse_address, addr) == message)

    print("\n[4] Coins snapshot")
    as_user("alice")
    alice = wallet.load()
    mine = [wallet.address_at(alice, 0, i) for i in range(2)]
    bad_cases = (
        ([{"txid": "zz", "vout": 0, "value": 1000, "address": mine[0]}], "Pièce n°1 invalide."),
        ([{"txid": "00" * 32, "vout": -1, "value": 1000, "address": mine[0]}], "Pièce n°1 invalide."),
        ([{"txid": "00" * 32, "vout": 0, "value": 0, "address": mine[0]}], "Pièce n°1 invalide."),
        ([{"txid": "00" * 32, "vout": 0, "value": True, "address": mine[0]}], "Pièce n°1 invalide."),
        ([{"txid": "00" * 32, "vout": 0, "value": 21_000_000 * 10 ** 8 + 1, "address": mine[0]}], "Pièce n°1 invalide."),
        ([{"txid": "00" * 32, "vout": 0, "value": 1000, "address": bob_addr}],
         "Pièce n°1 : cette adresse n'appartient pas à ce portefeuille."),
    )
    for entries, message in bad_cases:
        check(f"snapshot refused: {message}", refused(wallet.import_utxos, entries) == message)
    wallet.import_utxos(fake_utxos(mine, 50_000))
    check("a valid snapshot is kept, balance counts every coin", wallet.balance() == 100_000)

    print("\n[5] Offline payment, then the recipient checks it")
    message_for = {
        "dust": "Montant trop petit : 294 sats au minimum.",
        "insufficient": "Solde insuffisant : 100000 sats disponibles, il en faut plus (montant + frais).",
        "fee": "Frais trop élevés : refusé pour protéger ton argent.",
        "rate": "Taux de frais invalide : entre 1 et 500 sats par vbyte.",
        "amount": "Montant invalide.",
    }
    check("dust refused", refused(wallet.pay, bob_addr, 293) == message_for["dust"])
    check("insufficient balance refused", refused(wallet.pay, bob_addr, 100_000) == message_for["insufficient"])
    check("too-high fee refused", refused(wallet.pay, bob_addr, 1000, fee_rate=400) == message_for["fee"])
    check("fee rate out of range refused", refused(wallet.pay, bob_addr, 1000, fee_rate=0) == message_for["rate"])
    for bad in (-5, 0, 1.5, True, "1000", 21_000_000 * 10 ** 8 + 1):
        check(f"amount {bad!r} refused", refused(wallet.pay, bob_addr, bad) == message_for["amount"])
    check("a mainnet destination is refused",
          refused(wallet.pay, MAINNET, 1000) == "Adresse du réseau principal refusée : ce portefeuille "
                                                "n'utilise que signet (bitcoins de test).")
    check("nothing was committed by refused payments", wallet.balance() == 100_000)

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        text, details = wallet.pay(bob_addr, 30_000, fee_rate=2)
    check("the payment is an aetherpay1 text", text.startswith("aetherpay1:") and text == text.strip())
    check("the fee follows the rate (2 sat/vB, one input, two outputs)",
          details["fee"] == 2 * details["vsize"] and details["change"] == 50_000 - 30_000 - details["fee"])
    check("the spent coin is committed and never promised twice", wallet.balance() == 50_000)
    text2, details2 = wallet.pay(bob_addr, 40_000)
    check("a second payment uses only the other coin", wallet.balance() == 0
          and wallet.decode_payment(text)[0].vin[0].txid != wallet.decode_payment(text2)[0].vin[0].txid)
    check("with every coin committed, payment is refused",
          refused(wallet.pay, bob_addr, 1000) == "Solde insuffisant : 0 sats disponibles, il en faut plus (montant + frais).")
    check("committed coins survive a reload", "committed" in json.loads(
        (homes["alice"] / "wallet.json").read_text(encoding="utf-8")) and wallet.balance() == 0)

    as_user("bob")
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        report = wallet.check(text)
    shown = out.getvalue()
    check("the recipient sees the exact amount for them", report["to_me"] == 30_000)
    check("the recipient sees the exact fee", report["fee"] == details["fee"])
    check("every signature is verified", report["signatures_ok"] is True)
    check("it always says unconfirmed, never paid or received",
          "NON CONFIRMÉ" in shown and "pas encore de l'argent" in shown
          and "payé" not in shown.lower() and "reçu" not in shown.lower())

    as_user("dusty")
    wallet.create()
    dusty = wallet.load()
    many = [wallet.address_at(dusty, 0, i) for i in range(5)]
    entries = [{"txid": f"{i:064x}", "vout": 0, "value": 400, "address": many[i % 5]} for i in range(1, 260)]
    dusty["next_receive"] = 5
    client._write_json_file(wallet.wallet_file(), dusty)
    wallet.import_utxos(entries)
    check("more coins than one payment can carry gives a clear refusal",
          refused(wallet.pay, bob_addr, 90_000) == "Trop de petites pièces : un paiement en utilise au plus 200. "
                                                   "Paie un montant plus petit.")
    as_user("bob")

    print("\n[6] Tampered and foreign payments")
    body = text[len("aetherpay1:"):]
    flipped = "aetherpay1:" + body[:40] + ("A" if body[40] != "A" else "B") + body[41:]
    check("one changed character is refused",
          refused(wallet.check, flipped) == "Paiement illisible ou modifié : demande-le à nouveau.")
    check("a truncated payment is refused",
          refused(wallet.check, text[:-10]) == "Paiement illisible ou modifié : demande-le à nouveau.")
    check("garbage is refused", refused(wallet.check, "hello") == "Paiement illisible ou modifié : demande-le à nouveau.")
    tx, prevouts, at = wallet.decode_payment(text)
    tx.vout[0].value += 1  # one more sat for the recipient, re-encoded with a valid checksum
    forged = wallet.encode_payment(tx, prevouts, at)
    check("a payment changed after signing is refused",
          refused(wallet.check, forged) == "Signature invalide : ce paiement a été modifié ou est faux.")
    tx, prevouts, at = wallet.decode_payment(text)
    prevouts[0] = (prevouts[0][0] + 1000, prevouts[0][1])  # lie about the coin's value to hide the fee
    check("a lie about the spent coin's value is refused",
          refused(wallet.check, wallet.encode_payment(tx, prevouts, at))
          == "Signature invalide : ce paiement a été modifié ou est faux.")
    as_user("carol")
    wallet.create()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        report = wallet.check(text)
    check("a payment to someone else says so", report["to_me"] == 0
          and "Ce paiement ne te paie pas." in out.getvalue())
finally:
    client._KEY_DIR = original_key_dir
    for home in homes.values():
        shutil.rmtree(home, ignore_errors=True)

print(f"\n{'=' * 60}")
if FAILURES:
    print(f"FAILED: {len(FAILURES)} check(s) failed")
    sys.exit(1)
print("ALL CHECKS PASSED")
