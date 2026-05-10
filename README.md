# rpow

A tiny, self-contained **Reusable Proof-of-Work** system — inspired by Hal Finney's original RPOW (2004) and the modern rpow2 tribute. You run your own server, you mine with your own miner, you control the ledger.

Everything is local. No email, no magic links, no CAPTCHA, no remote bridge — just keys, hashes, and a SQLite file.

## What's here

- `src/shared/` — proof-of-work primitives (SHA-256, trailing-zero-bit target, nonce encoding) and token schema.
- `src/server/` — Express API: `/register`, `/challenge`, `/mint`, `/balance`, `/ledger`, `/send`. Issues Ed25519-signed tokens. Stores everything in SQLite.
- `src/miner/` — CLI miner: generates a keypair, registers, and loops `challenge -> mine -> mint` forever, printing hash rate.

## Quick start

```bash
npm install
npm run build

# Terminal 1: start the server (default difficulty = 18 bits, about a second per solve on a laptop)
PORT=8787 DIFFICULTY_BITS=18 npm run server

# Terminal 2: mine against it
RPOW_SERVER=http://localhost:8787 npm run mine
```

The miner prints each minted token's id, value, and running hashes/sec. The server's SQLite file lives in `./data/rpow.sqlite`.

## HTTP API

| Method | Path         | Body / Purpose |
|--------|--------------|----------------|
| POST   | `/register`  | `{ public_key_hex }` — register a miner identity |
| POST   | `/challenge` | `{ miner_id, signature_hex }` — issue a fresh PoW challenge |
| POST   | `/mint`      | `{ challenge_id, solution_nonce, signature_hex }` — claim reward if solution is valid |
| POST   | `/send`      | `{ token_id, to_miner_id, signature_hex }` — transfer a token |
| GET    | `/balance/:miner_id` | list of owned tokens + sum |
| GET    | `/ledger`    | last 100 mints + transfers |

All mutating calls are authenticated by Ed25519 signature over a canonical challenge string; the server keeps each miner's public key on file.

## Tuning

- `DIFFICULTY_BITS` — how many trailing zero bits the SHA-256(`nonce_prefix || counter`) must have. 18 ≈ instant, 24 ≈ a few seconds, 28 ≈ tens of seconds on a laptop.
- `REWARD_BASE_UNITS` — base units credited per successful mint (default: 100).
- `CHALLENGE_TTL_MS` — how long an issued challenge stays valid (default: 5 min).
