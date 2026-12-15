#!/usr/bin/env python3
"""
AetherNode — offline bitcoin wallet, SIGNET ONLY (test coins, no value).

What works without any network: create or restore a wallet (12 words,
BIP84 native segwit), give a receive address, sign a payment from the last
snapshot of your coins and turn it into an `aetherpay1:` text that can
travel by SMS, Bluetooth, USB or paper, and let the recipient check it.

What it is not: money. During a total outage nobody can confirm a bitcoin
payment; only the Bitcoin network does. A checked payment is a signed
promise until someone with a connection hands it to the network and it is
confirmed; until then the sender can still spend the same coins elsewhere.
The output always says so and never says "paid".

    python wallet.py create | restore | address | balance
    python wallet.py utxos-import coins.json
    python wallet.py pay <tb1… address> <amount in sats> [--fee-rate N]
    python wallet.py check <aetherpay1:…>
"""

import argparse
import base64
import hashlib
import math
import re
import struct
import sys
from datetime import datetime, timezone

from embit import bip32, bip39, ec, script
from embit.networks import NETWORKS
from embit.transaction import Transaction, TransactionInput, TransactionOutput

import client
from client import BOLD, CYAN, DIM, GREEN, RED, RESET, YELLOW

NETWORK_NAME = "signet"          # a constant on purpose: no option switches it to the real network
NETWORK = NETWORKS["signet"]
_NET_BYTE = 2                    # inside aetherpay1 texts; any other value is refused
ACCOUNT = "m/84h/1h/0h"          # BIP84, coin type 1 (test networks)
GAP = 20
DUST_SATS = 294                  # smallest standard p2wpkh output
MAX_SATS = 21_000_000 * 100_000_000
MIN_FEE_RATE, MAX_FEE_RATE = 1, 500
MAX_FEE_SATS = 50_000
MAX_INPUTS = 200                 # the aetherpay1 format counts spent coins on one byte
PREFIX = "aetherpay1:"
_TXID_RE = re.compile(r"^[0-9a-f]{64}$")

_BAD_PAYMENT = "Paiement illisible ou modifié : demande-le à nouveau."
_BAD_SIGNATURE = "Signature invalide : ce paiement a été modifié ou est faux."
_MAINNET = "Adresse du réseau principal refusée : ce portefeuille n'utilise que signet (bitcoins de test)."


class WalletError(Exception):
    """A refusal; the message is shown to the user as is."""


# ─── Storage ─────────────────────────────────────────────────────────────────

def wallet_file():
    return client._KEY_DIR / "wallet.json"


def load() -> dict:
    path = wallet_file()
    if not path.exists():
        raise WalletError("Aucun portefeuille. Crée-le avec : python wallet.py create")
    try:
        data = client._read_json_file(path)
    except ValueError:
        raise WalletError("wallet.json est illisible.") from None
    if data.get("network") != NETWORK_NAME or not isinstance(data.get("mnemonic"), str):
        raise WalletError("wallet.json est illisible.")
    return data


def _save(data: dict) -> None:
    client._write_json_file(wallet_file(), data)


def _new_wallet(mnemonic: str) -> None:
    if wallet_file().exists():
        raise WalletError("Un portefeuille existe déjà : il n'est jamais remplacé.")
    _save({"version": 1, "network": NETWORK_NAME, "mnemonic": mnemonic,
           "next_receive": 0, "next_change": 0, "utxos": [], "snapshot_at": None, "committed": []})


def create() -> str:
    """A new wallet; returns its 12 words (shown once, to write on paper)."""
    if wallet_file().exists():
        raise WalletError("Un portefeuille existe déjà : il n'est jamais remplacé.")
    import secrets
    words = bip39.mnemonic_from_bytes(secrets.token_bytes(16))
    _new_wallet(words)
    return words


def restore(mnemonic: str) -> None:
    words = " ".join(str(mnemonic).lower().split())
    if len(words.split()) != 12 or not bip39.mnemonic_is_valid(words):
        raise WalletError("Phrase de secours invalide (12 mots attendus, vérifie l'orthographe).")
    _new_wallet(words)


# ─── Keys and addresses ──────────────────────────────────────────────────────

def _root(data: dict):
    return bip32.HDKey.from_seed(bip39.mnemonic_to_seed(data["mnemonic"]))


def _key(root, chain: int, index: int):
    return root.derive(f"{ACCOUNT}/{chain}/{index}")


def address_at(data: dict, chain: int, index: int) -> str:
    return script.p2wpkh(_key(_root(data), chain, index).to_public()).address(NETWORK)


def _my_addresses(data: dict) -> dict:
    """{address: (chain, index)} for every address this wallet may have used."""
    root = _root(data)
    out = {}
    for chain, used in ((0, data.get("next_receive", 0)), (1, data.get("next_change", 0))):
        for index in range(int(used) + GAP):
            out[script.p2wpkh(_key(root, chain, index).to_public()).address(NETWORK)] = (chain, index)
    return out


def new_address() -> str:
    data = load()
    index = int(data.get("next_receive", 0))
    data["next_receive"] = index + 1
    _save(data)
    return address_at(data, 0, index)


def parse_address(addr):
    """The scriptPubKey of a signet bech32 address; mainnet and garbage are refused."""
    if not isinstance(addr, str) or not addr:
        raise WalletError("Adresse invalide.")
    lowered = addr.strip().lower()
    if lowered.startswith("bc1") or addr[:1] in ("1", "3"):
        raise WalletError(_MAINNET)
    if not lowered.startswith("tb1"):
        raise WalletError("Adresse invalide.")
    try:
        spk = script.address_to_scriptpubkey(lowered)
        if spk.address(NETWORK) != lowered:
            raise ValueError
    except Exception:
        raise WalletError("Adresse invalide.") from None
    return spk


# ─── Coins ───────────────────────────────────────────────────────────────────

def _valid_sats(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value <= MAX_SATS


def import_utxos(entries, at=None) -> None:
    """Replace the snapshot of this wallet's coins (from a sync, or a file)."""
    data = load()
    mine = _my_addresses(data)
    if not isinstance(entries, list):
        raise WalletError("Instantané invalide.")
    utxos = []
    for n, entry in enumerate(entries, 1):
        ok = (isinstance(entry, dict) and isinstance(entry.get("txid"), str) and _TXID_RE.match(entry["txid"])
              and isinstance(entry.get("vout"), int) and not isinstance(entry.get("vout"), bool)
              and 0 <= entry["vout"] < 2 ** 32 and _valid_sats(entry.get("value"))
              and isinstance(entry.get("address"), str))
        if not ok:
            raise WalletError(f"Pièce n°{n} invalide.")
        if entry["address"] not in mine:
            raise WalletError(f"Pièce n°{n} : cette adresse n'appartient pas à ce portefeuille.")
        chain, index = mine[entry["address"]]
        utxos.append({"txid": entry["txid"], "vout": entry["vout"], "value": entry["value"],
                      "address": entry["address"], "chain": chain, "index": index})
    outpoints = {f"{u['txid']}:{u['vout']}" for u in utxos}
    data["utxos"] = utxos
    data["snapshot_at"] = at or datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    data["committed"] = [c for c in data.get("committed", []) if c in outpoints]
    _save(data)


def _available(data: dict) -> list:
    committed = set(data.get("committed", []))
    return [u for u in data.get("utxos", []) if f"{u['txid']}:{u['vout']}" not in committed]


def balance() -> int:
    return sum(u["value"] for u in _available(load()))


# ─── Paying offline ──────────────────────────────────────────────────────────

def _vsize(n_in: int, n_out: int) -> int:
    return math.ceil(10.5 + 68 * n_in + 31 * n_out)


def pay(address, amount, fee_rate=1):
    """Sign a payment offline; returns (aetherpay1 text, details). The coins
    it spends are committed so they are never promised twice."""
    if not _valid_sats(amount):
        raise WalletError("Montant invalide.")
    destination = parse_address(address)
    if amount < DUST_SATS:
        raise WalletError(f"Montant trop petit : {DUST_SATS} sats au minimum.")
    if not isinstance(fee_rate, int) or isinstance(fee_rate, bool) or not MIN_FEE_RATE <= fee_rate <= MAX_FEE_RATE:
        raise WalletError(f"Taux de frais invalide : entre {MIN_FEE_RATE} et {MAX_FEE_RATE} sats par vbyte.")
    data = load()
    coins = sorted(_available(data), key=lambda u: (-u["value"], u["txid"], u["vout"]))
    available = sum(u["value"] for u in coins)
    chosen, total = [], 0
    plan = None
    for coin in coins[:MAX_INPUTS]:
        chosen.append(coin)
        total += coin["value"]
        fee2 = fee_rate * _vsize(len(chosen), 2)
        if total - amount - fee2 >= DUST_SATS:
            plan = (fee2, total - amount - fee2, _vsize(len(chosen), 2))
            break
        fee1 = fee_rate * _vsize(len(chosen), 1)
        if total - amount - fee1 >= 0:
            plan = (total - amount, 0, _vsize(len(chosen), 1))  # leftover too small for change: it goes to fees
            break
    if plan is None and len(coins) > MAX_INPUTS:
        raise WalletError(f"Trop de petites pièces : un paiement en utilise au plus {MAX_INPUTS}. "
                          f"Paie un montant plus petit.")
    if plan is None:
        raise WalletError(f"Solde insuffisant : {available} sats disponibles, il en faut plus (montant + frais).")
    fee, change, vsize = plan
    if fee > MAX_FEE_SATS or (fee > amount // 10 and fee > 1000):
        raise WalletError("Frais trop élevés : refusé pour protéger ton argent.")

    root = _root(data)
    vin = [TransactionInput(bytes.fromhex(c["txid"]), c["vout"]) for c in chosen]
    vout = [TransactionOutput(amount, destination)]
    change_index = int(data.get("next_change", 0))
    if change:
        vout.append(TransactionOutput(change, script.p2wpkh(_key(root, 1, change_index).to_public())))
    tx = Transaction(vin=vin, vout=vout)
    prevouts = []
    for i, coin in enumerate(chosen):
        key = _key(root, coin["chain"], coin["index"])
        spk = script.p2wpkh(key.to_public())
        digest = tx.sighash_segwit(i, script.p2pkh_from_p2wpkh(spk), coin["value"])
        tx.vin[i].witness = script.witness_p2wpkh(key.key.sign(digest), key.to_public())
        prevouts.append((coin["value"], spk.data))

    data["committed"] = sorted(set(data.get("committed", [])) | {f"{c['txid']}:{c['vout']}" for c in chosen})
    if change:
        data["next_change"] = change_index + 1
    _save(data)
    snapshot = _snapshot_epoch(data.get("snapshot_at"))
    return encode_payment(tx, prevouts, snapshot), {"fee": fee, "change": change, "vsize": vsize,
                                                    "inputs": len(chosen)}


def _snapshot_epoch(iso) -> int:
    try:
        return int(datetime.fromisoformat(str(iso)).timestamp())
    except (ValueError, OverflowError):
        return 0


# ─── The aetherpay1 text ─────────────────────────────────────────────────────

def encode_payment(tx, prevouts, snapshot_epoch: int) -> str:
    """Version, network, snapshot time, each spent coin's value and script,
    the signed transaction, and a 4-byte checksum; base32 so it survives SMS
    and copying by hand."""
    body = bytes([1, _NET_BYTE]) + struct.pack("<I", max(0, min(int(snapshot_epoch), 2 ** 32 - 1)))
    body += bytes([len(prevouts)])
    for value, spk in prevouts:
        body += struct.pack("<Q", value) + bytes([len(spk)]) + bytes(spk)
    body += tx.serialize()
    raw = body + hashlib.sha256(body).digest()[:4]
    return PREFIX + base64.b32encode(raw).decode().rstrip("=")


def decode_payment(text):
    """(transaction, [(value, scriptPubKey bytes)], snapshot epoch); refuses anything altered."""
    try:
        text = str(text).strip()
        if not text.lower().startswith(PREFIX):
            raise ValueError
        b32 = text[len(PREFIX):].upper()
        raw = base64.b32decode(b32 + "=" * (-len(b32) % 8))
        body, checksum = raw[:-4], raw[-4:]
        if len(raw) < 12 or hashlib.sha256(body).digest()[:4] != checksum:
            raise ValueError
        if body[0] != 1:
            raise ValueError
        if body[1] != _NET_BYTE:
            raise WalletError("Paiement d'un autre réseau : refusé.")
        snapshot = struct.unpack("<I", body[2:6])[0]
        count, pos, prevouts = body[6], 7, []
        for _ in range(count):
            value = struct.unpack("<Q", body[pos:pos + 8])[0]
            length = body[pos + 8]
            spk = body[pos + 9:pos + 9 + length]
            if len(spk) != length:
                raise ValueError
            prevouts.append((value, spk))
            pos += 9 + length
        tx = Transaction.parse(body[pos:])
        if tx.serialize() != body[pos:] or len(tx.vin) != count or count == 0:
            raise ValueError
        return tx, prevouts, snapshot
    except WalletError:
        raise
    except Exception:
        raise WalletError(_BAD_PAYMENT) from None


def _verify_inputs(tx, prevouts) -> None:
    for i, (value, spk) in enumerate(prevouts):
        try:
            items = tx.vin[i].witness.items
            if len(items) != 2 or items[0][-1] != 1 or len(spk) != 22 or spk[:2] != b"\x00\x14":
                raise ValueError
            pub = ec.PublicKey.parse(items[1])
            if script.p2wpkh(pub).data != spk or not _valid_sats(value):
                raise ValueError
            digest = tx.sighash_segwit(i, script.p2pkh_from_p2wpkh(script.Script(spk)), value)
            if not pub.verify(ec.Signature.parse(items[0][:-1]), digest):
                raise ValueError
        except Exception:
            raise WalletError(_BAD_SIGNATURE) from None


def check(text) -> dict:
    """What a received aetherpay1 text promises to this wallet. Never money
    until the Bitcoin network confirms it, and it says so."""
    tx, prevouts, snapshot = decode_payment(text)
    _verify_inputs(tx, prevouts)
    spent = sum(v for v, _ in prevouts)
    sent = sum(o.value for o in tx.vout)
    if sent > spent:
        raise WalletError("Paiement invalide : il dépense plus que ses pièces.")
    mine = _my_addresses(load())
    to_me = 0
    for out in tx.vout:
        try:
            if out.script_pubkey.address(NETWORK) in mine:
                to_me += out.value
        except Exception:
            continue
    fee = spent - sent
    when = (datetime.fromtimestamp(snapshot, timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
            if snapshot else "inconnue")
    print(f"\n  {YELLOW}{BOLD}Promesse de paiement signée — NON CONFIRMÉE : ce n'est pas encore de l'argent.{RESET}")
    if to_me:
        print(f"  Pour toi : {BOLD}{to_me} sats{RESET} (signet, bitcoins de test)")
    else:
        print(f"  {RED}Ce paiement ne te paie pas.{RESET}")
    print(f"  Frais : {fee} sats")
    print(f"  Pièces dépensées : {len(prevouts)}, signatures vérifiées ; leur disponibilité ne se vérifie pas hors ligne.")
    print(f"  Instantané de l'expéditeur : {when}")
    print(f"  {DIM}Il ne deviendra de l'argent qu'une fois transmis au réseau Bitcoin et confirmé. "
          f"D'ici là, l'expéditeur peut encore dépenser ces pièces ailleurs.{RESET}\n")
    return {"to_me": to_me, "fee": fee, "signatures_ok": True, "snapshot": snapshot,
            "outputs": [(o.value, o.script_pubkey.data.hex()) for o in tx.vout]}


# ─── Command line ────────────────────────────────────────────────────────────

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="wallet", description="AetherNode offline wallet — signet (test coins) only")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("create", help="Create a wallet and show its 12 words once")
    sub.add_parser("restore", help="Restore a wallet from its 12 words (asked, never on the command line)")
    sub.add_parser("address", help="Show a new receive address")
    sub.add_parser("balance", help="Coins in the last snapshot, minus those already promised")
    p_imp = sub.add_parser("utxos-import", help="Load a snapshot of this wallet's coins (JSON list)")
    p_imp.add_argument("file")
    p_pay = sub.add_parser("pay", help="Sign a payment offline and print it as an aetherpay1 text")
    p_pay.add_argument("address")
    p_pay.add_argument("amount", type=int, help="Amount in sats")
    p_pay.add_argument("--fee-rate", type=int, default=1, help="sats per vbyte (default 1)")
    p_check = sub.add_parser("check", help="Check a received aetherpay1 text")
    p_check.add_argument("text")
    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            words = create()
            print(f"\n  {GREEN}✓ Portefeuille signet créé (bitcoins de test).{RESET}")
            print(f"\n  {BOLD}Tes 12 mots de secours, à écrire sur papier maintenant :{RESET}\n\n  {words}\n")
            print(f"  {DIM}Ils ne seront plus jamais affichés. Qui les a peut tout dépenser.{RESET}\n")
        elif args.command == "restore":
            restore(input("  Tes 12 mots de secours : "))
            print(f"\n  {GREEN}✓ Portefeuille restauré.{RESET}\n")
        elif args.command == "address":
            print(f"\n  {BOLD}Adresse de réception (signet) :{RESET} {GREEN}{new_address()}{RESET}\n")
        elif args.command == "balance":
            data = load()
            print(f"\n  {balance()} sats disponibles (instantané : {data.get('snapshot_at') or 'aucun'})\n")
        elif args.command == "utxos-import":
            import json
            with open(args.file, encoding="utf-8") as fh:
                import_utxos(json.load(fh))
            print(f"\n  {GREEN}✓ Instantané chargé : {balance()} sats disponibles.{RESET}\n")
        elif args.command == "pay":
            text, details = pay(args.address, args.amount, fee_rate=args.fee_rate)
            print(f"\n  {BOLD}Promesse de paiement signée, à donner au destinataire :{RESET}\n\n  {CYAN}{text}{RESET}\n")
            print(f"  Montant : {args.amount} sats   Frais : {details['fee']} sats   Monnaie rendue : {details['change']} sats")
            print(f"  {DIM}Rien n'est envoyé au réseau : ce sera de l'argent seulement une fois transmis et confirmé.{RESET}\n")
        elif args.command == "check":
            check(args.text)
    except WalletError as exc:
        print(f"\n  {RED}✗ {client._safe_display(exc)}{RESET}\n")
        return 1
    except (OSError, ValueError) as exc:
        print(f"\n  {RED}✗ {client._safe_display(exc)}{RESET}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
