# AetherNode

[![CI](https://github.com/Barack-zero-to-one/Aethernode/actions/workflows/ci.yml/badge.svg)](https://github.com/Barack-zero-to-one/Aethernode/actions/workflows/ci.yml)

> Zero-trust decentralized messaging. Your identity is a key. Your words are unreadable to the network.

---

## Start here (Windows, nothing to install)

1. **Get `AetherNode.zip`** from someone you trust, for example over WhatsApp. Unzip it. Before opening it, compare its fingerprint with them over the phone: they read the SHA-256 the build printed, you check yours with `certutil -hashfile AetherNode.exe SHA256` in a command prompt. If the two do not match, do not open it.
2. **Double-click `AetherNode.exe`.** The first time, Windows may say "Windows protected your PC": choose "More info", then "Run anyway". The app connects to Tor by itself, which takes a few seconds to a minute.
3. **Type your name.** The people you write to will see it.
4. **Send your code.** The app shows your code and copies it: paste it in WhatsApp to your friend. Your friend does the same.
5. **Paste your friend's code** and type their first name. The chat opens. Call each other once and compare the fingerprint the app shows: if it is the same on both sides, nobody swapped the codes.

Next time, a double-click opens the chat directly. Type a message and press Enter; `/history` shows earlier messages; `/q` quits.

What it needs and what it does not do yet: someone you trust must run a relay (see [Deployment](docs/TECHNICAL.md#deployment-tor-hidden-service)), and the file must have been built with that relay's address. It runs on Windows only for now. If Tor is blocked where you are, it cannot connect yet. Everything below this section is for people who build, run or review AetherNode.

## What it protects

There is no account and no phone number: your identity is a key pair kept on your own computer, and the code you hand out is your address. Every message is encrypted and signed on your machine, so the relay that stores it only ever holds bytes it cannot read, and it cannot change them without the signature breaking. Everything travels through Tor to a relay that has no public address, so neither the relay nor anyone watching the network learns your IP address; inboxes are addressed by identifiers that change every day, and messages expire on their own (7 days by default). Anyone can run a relay, so there is no single company to pressure or switch off. Honest limits: a relay that is down stops the conversation until it is back, and an attacker who controls your computer can read what you read.

## Quick Start

`relay.py` binds a Unix domain socket and requires Linux, macOS, or WSL, since it has no public network interface at all. `client.py` runs anywhere Python and Tor are available, including native Windows, as long as it is pointed at a relay's `.onion` address. Tor must already be installed with its SocksPort running, on `127.0.0.1:9050` by default, before the client can be used; see [Deployment](docs/TECHNICAL.md#deployment-tor-hidden-service) for setting up the relay's hidden service.

```bash
pip install -r requirements.txt

# Terminal 1: start the relay (Linux/macOS/WSL; requires Tor's torrc already
# pointing a HiddenServicePort at this socket; see Deployment)
python relay.py --socket-path ./aether-relay.sock

# Terminal 2: Alice registers her identity
python client.py register
# → copy the address shown (aether1:...)

# Terminal 3: Bob registers (different identity dir for local testing)
AETHER_HOME=~/.aether_bob python client.py register
# → copy Bob's address (in real use, exchanged in person, e.g. as a QR code)

# Alice sends an encrypted message to Bob (via Tor, over the relay's .onion address)
python client.py send http://<56charbase32>.onion <BOB_ADDRESS> "Hello, free world"

# Bob fetches and decrypts his inbox
AETHER_HOME=~/.aether_bob python client.py fetch http://<56charbase32>.onion
# → ✓ Signature verified  (green)
# → Content : Hello, free world
```

On Windows, replace `AETHER_HOME=~/.aether_bob` with `set AETHER_HOME=%USERPROFILE%\.aether_bob` before the command.

### Windows in one file

`packaging/build_windows.py` builds a single `AetherNode.exe` of about 20 MB, with Tor inside and the relay's address baked in, small enough to send over WhatsApp as `AetherNode.zip`:

```bash
pip install -r requirements.txt -r requirements-build.txt
python packaging/build_windows.py --relay http://<56charbase32>.onion
```

### Host the relay on your own PC

No Linux and no paid server are needed: `AetherNode.exe --host` runs the relay on your own Windows PC and publishes it through Tor with an onion address that never changes. The window shows that address and the command to build your friends' file with it. Your PC must stay on, with that window open, while you talk.

### Offline bitcoin (signet test coins only, not money yet)

When the Internet is cut, people still need to pay each other. `wallet.py` is the first step toward that: it keeps a bitcoin wallet made from 12 words, signs a payment with no connection at all, and turns it into a short `aetherpay1:` text that can travel by SMS, Bluetooth, USB or on paper. The person being paid runs `check` on that text: every signature is verified against the coins it spends, and the amount and the fee are shown.

It runs on signet, Bitcoin's test network, whose coins have no value, and nothing in it can switch to the real network. A checked payment is a **signed promise, not money**, until someone with a connection hands it to the Bitcoin network and it is confirmed, and `check` says so every time. Next come syncing coins and broadcasting over Tor, sending payments by SMS or QR code, and paying from the Windows app.

```bash
python wallet.py create            # shows your 12 words once: write them on paper
python wallet.py address           # a tb1… address to receive test coins
python wallet.py utxos-import coins.json
python wallet.py pay tb1q… 30000   # amount in sats; prints an aetherpay1:… text
python wallet.py check aetherpay1:…
```

## More

The full technical documentation is in [docs/TECHNICAL.md](docs/TECHNICAL.md): [Cryptographic Flow](docs/TECHNICAL.md#cryptographic-flow), [Command Reference](docs/TECHNICAL.md#command-reference), [Security Properties](docs/TECHNICAL.md#security-properties), [Architecture](docs/TECHNICAL.md#architecture), [Federation (Gossip)](docs/TECHNICAL.md#federation-gossip), [Data Retention (TTL, Quotas, and Deletion)](docs/TECHNICAL.md#data-retention-ttl-quotas-and-deletion), [Metadata-Hiding (Rotating Recipient Identifiers)](docs/TECHNICAL.md#metadata-hiding-rotating-recipient-identifiers), [Hardening](docs/TECHNICAL.md#hardening), [Key Storage](docs/TECHNICAL.md#key-storage), [Deployment (Tor Hidden Service)](docs/TECHNICAL.md#deployment-tor-hidden-service), [Host the relay on your own PC](docs/TECHNICAL.md#host-the-relay-on-your-own-pc-no-linux-no-server), [Windows in one file (nothing to install)](docs/TECHNICAL.md#windows-in-one-file-nothing-to-install), [Offline bitcoin (signet test coins only, not money yet)](docs/TECHNICAL.md#offline-bitcoin-signet-test-coins-only-not-money-yet), [Dependency](docs/TECHNICAL.md#dependency) and [Continuous Integration](docs/TECHNICAL.md#continuous-integration). The design background is there too: [The Problem](docs/TECHNICAL.md#the-problem), [The Solution](docs/TECHNICAL.md#the-solution), [Why This Is Censorship-Resistant](docs/TECHNICAL.md#why-this-is-censorship-resistant).
