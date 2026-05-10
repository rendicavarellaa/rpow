import { Router, type Request, type Response } from 'express';
import { randomUUID, randomBytes, createHash } from 'node:crypto';
import * as ed from '@noble/ed25519';
import type Database from 'better-sqlite3';
import { toHex, fromHex } from '../shared/hex.js';
import { verifySolution } from '../shared/pow.js';
import {
  challengeSigningMessage,
  mintSigningMessage,
  sendSigningMessage,
  tokenSigningPayload,
  CHALLENGE_SIG_FRESHNESS_MS,
} from '../shared/protocol.js';
import type { ServerConfig } from './config.js';
import type { ServerIdentity } from './identity.js';
import type { ChallengeRow, MinerRow, TokenRow, LedgerEventRow } from './db.js';

export function buildRoutes(
  db: Database.Database,
  config: ServerConfig,
  server: ServerIdentity,
): Router {
  const r = Router();

  // -----------------------------------------------------------------------
  // helpers

  const getMiner = db.prepare<[string], MinerRow>(
    'SELECT id, public_key_hex, registered_at_ms FROM miners WHERE id = ?',
  );

  async function verifyMinerSig(
    minerId: string,
    message: string,
    signatureHex: string,
  ): Promise<{ ok: true; miner: MinerRow } | { ok: false; error: string; message: string }> {
    const miner = getMiner.get(minerId);
    if (!miner) return { ok: false, error: 'UNKNOWN_MINER', message: `no miner with id ${minerId}` };
    let sig: Uint8Array;
    try {
      sig = fromHex(signatureHex);
    } catch {
      return { ok: false, error: 'BAD_SIGNATURE', message: 'signature_hex is not valid hex' };
    }
    const pub = fromHex(miner.public_key_hex);
    const msg = new TextEncoder().encode(message);
    const ok = await ed.verifyAsync(sig, msg, pub);
    if (!ok) return { ok: false, error: 'BAD_SIGNATURE', message: 'signature did not verify' };
    return { ok: true, miner };
  }

  // -----------------------------------------------------------------------
  // POST /register  { public_key_hex } -> { miner_id }

  r.post('/register', (req: Request, res: Response) => {
    const publicKeyHex = String(req.body?.public_key_hex ?? '');
    if (!/^[0-9a-f]{64}$/.test(publicKeyHex)) {
      return res.status(400).json({ error: 'BAD_REQUEST', message: 'public_key_hex must be 64 hex chars' });
    }
    // Derive a stable miner_id from the public key so the same key always
    // maps to the same identity.
    const minerId = createHash('sha256').update(fromHex(publicKeyHex)).digest('hex').slice(0, 32);
    const existing = getMiner.get(minerId);
    if (existing) {
      if (existing.public_key_hex !== publicKeyHex) {
        return res.status(409).json({ error: 'MINER_ID_COLLISION', message: 'id collision; this should never happen' });
      }
      return res.json({ miner_id: minerId, already_registered: true });
    }
    db.prepare(
      'INSERT INTO miners(id, public_key_hex, registered_at_ms) VALUES(?, ?, ?)',
    ).run(minerId, publicKeyHex, Date.now());
    return res.json({ miner_id: minerId, already_registered: false });
  });

  // -----------------------------------------------------------------------
  // POST /challenge  { miner_id, timestamp_ms, signature_hex }
  //   -> { challenge_id, nonce_prefix_hex, difficulty_bits, expires_at_ms }

  r.post('/challenge', async (req: Request, res: Response) => {
    const minerId = String(req.body?.miner_id ?? '');
    const tsMs = Number(req.body?.timestamp_ms);
    const signatureHex = String(req.body?.signature_hex ?? '');
    if (!minerId || !Number.isFinite(tsMs) || !signatureHex) {
      return res.status(400).json({ error: 'BAD_REQUEST', message: 'miner_id, timestamp_ms, signature_hex required' });
    }
    const drift = Math.abs(Date.now() - tsMs);
    if (drift > CHALLENGE_SIG_FRESHNESS_MS) {
      return res.status(400).json({ error: 'STALE_TIMESTAMP', message: `timestamp drift ${drift}ms exceeds window` });
    }
    const v = await verifyMinerSig(minerId, challengeSigningMessage(minerId, tsMs), signatureHex);
    if (!v.ok) return res.status(401).json(v);

    // Reuse an existing unsolved, unexpired challenge if present.
    const pending = db
      .prepare<[string, number], ChallengeRow>(
        `SELECT id, miner_id, nonce_prefix_hex, difficulty_bits, issued_at_ms, expires_at_ms, claimed_at_ms
         FROM challenges
         WHERE miner_id = ? AND claimed_at_ms IS NULL AND expires_at_ms > ?
         ORDER BY issued_at_ms DESC LIMIT 1`,
      )
      .get(minerId, Date.now());
    if (pending) {
      return res.json({
        challenge_id: pending.id,
        nonce_prefix_hex: pending.nonce_prefix_hex,
        difficulty_bits: pending.difficulty_bits,
        expires_at_ms: pending.expires_at_ms,
      });
    }

    const id = randomUUID();
    const noncePrefix = randomBytes(16);
    const issuedAt = Date.now();
    const expiresAt = issuedAt + config.challengeTtlMs;
    db.prepare(
      `INSERT INTO challenges(id, miner_id, nonce_prefix_hex, difficulty_bits, issued_at_ms, expires_at_ms)
       VALUES(?, ?, ?, ?, ?, ?)`,
    ).run(id, minerId, toHex(noncePrefix), config.difficultyBits, issuedAt, expiresAt);
    return res.json({
      challenge_id: id,
      nonce_prefix_hex: toHex(noncePrefix),
      difficulty_bits: config.difficultyBits,
      expires_at_ms: expiresAt,
    });
  });

  // -----------------------------------------------------------------------
  // POST /mint  { miner_id, challenge_id, solution_nonce, signature_hex }
  //   -> { token: {...}, reward_base_units }

  r.post('/mint', async (req: Request, res: Response) => {
    const minerId = String(req.body?.miner_id ?? '');
    const challengeId = String(req.body?.challenge_id ?? '');
    const solutionNonce = String(req.body?.solution_nonce ?? '');
    const signatureHex = String(req.body?.signature_hex ?? '');
    if (!minerId || !challengeId || !solutionNonce || !signatureHex) {
      return res.status(400).json({ error: 'BAD_REQUEST', message: 'missing required fields' });
    }
    if (!/^\d{1,25}$/.test(solutionNonce)) {
      return res.status(400).json({ error: 'BAD_REQUEST', message: 'solution_nonce must be a decimal integer' });
    }
    const v = await verifyMinerSig(
      minerId,
      mintSigningMessage(minerId, challengeId, solutionNonce),
      signatureHex,
    );
    if (!v.ok) return res.status(401).json(v);

    // Atomic claim: lock the row, verify PoW, mark claimed, issue token.
    const claimTx = db.transaction(() => {
      const ch = db
        .prepare<[string, string], ChallengeRow>(
          `SELECT id, miner_id, nonce_prefix_hex, difficulty_bits, issued_at_ms, expires_at_ms, claimed_at_ms
           FROM challenges WHERE id = ? AND miner_id = ?`,
        )
        .get(challengeId, minerId);
      if (!ch) return { error: 'UNKNOWN_CHALLENGE' as const, message: 'no such challenge for this miner' };
      if (ch.claimed_at_ms !== null) return { error: 'ALREADY_CLAIMED' as const, message: 'challenge already claimed' };
      if (ch.expires_at_ms < Date.now()) return { error: 'CHALLENGE_EXPIRED' as const, message: 'challenge expired' };

      const nonce = BigInt(solutionNonce);
      const ok = verifySolution(fromHex(ch.nonce_prefix_hex), nonce, ch.difficulty_bits);
      if (!ok) return { error: 'INVALID_SOLUTION' as const, message: 'hash does not meet difficulty' };

      db.prepare('UPDATE challenges SET claimed_at_ms = ? WHERE id = ?').run(Date.now(), ch.id);

      const tokenId = randomUUID();
      const issuedAt = Date.now();
      const value = config.rewardBaseUnits.toString();

      // Sign the token payload with the server's long-term Ed25519 key.
      const payload = tokenSigningPayload({
        id: tokenId,
        owner_miner_id: minerId,
        value_base_units: value,
        issued_at_ms: issuedAt,
      });
      // Sync sign — we've plugged sha512 in on the identity module.
      const sig = ed.sign(new TextEncoder().encode(payload), server.privateKey);
      const sigHex = toHex(sig);

      db.prepare(
        `INSERT INTO tokens(id, owner_miner_id, value_base_units, issued_at_ms, server_sig_hex, state)
         VALUES(?, ?, ?, ?, ?, 'VALID')`,
      ).run(tokenId, minerId, value, issuedAt, sigHex);

      db.prepare(
        `INSERT INTO ledger_events(ts_ms, kind, token_id, from_miner_id, to_miner_id, value_base_units)
         VALUES(?, 'MINT', ?, NULL, ?, ?)`,
      ).run(issuedAt, tokenId, minerId, value);

      return {
        token: {
          id: tokenId,
          owner_miner_id: minerId,
          value_base_units: value,
          issued_at_ms: issuedAt,
          server_sig_hex: sigHex,
        },
        reward_base_units: value,
      };
    });

    const result = claimTx();
    if ('error' in result) {
      const status = result.error === 'CHALLENGE_EXPIRED' ? 410 : result.error === 'INVALID_SOLUTION' ? 400 : 409;
      return res.status(status).json(result);
    }
    return res.json(result);
  });

  // -----------------------------------------------------------------------
  // POST /send  { miner_id, token_id, to_miner_id, signature_hex }

  r.post('/send', async (req: Request, res: Response) => {
    const fromId = String(req.body?.miner_id ?? '');
    const tokenId = String(req.body?.token_id ?? '');
    const toId = String(req.body?.to_miner_id ?? '');
    const signatureHex = String(req.body?.signature_hex ?? '');
    if (!fromId || !tokenId || !toId || !signatureHex) {
      return res.status(400).json({ error: 'BAD_REQUEST', message: 'missing required fields' });
    }
    if (fromId === toId) {
      return res.status(400).json({ error: 'BAD_REQUEST', message: 'cannot send to self' });
    }
    const v = await verifyMinerSig(
      fromId,
      sendSigningMessage(fromId, tokenId, toId),
      signatureHex,
    );
    if (!v.ok) return res.status(401).json(v);

    const tx = db.transaction(() => {
      const to = getMiner.get(toId);
      if (!to) return { error: 'UNKNOWN_RECIPIENT' as const, message: 'recipient miner not registered' };
      const tok = db
        .prepare<[string], TokenRow>(
          `SELECT id, owner_miner_id, value_base_units, issued_at_ms, server_sig_hex, state
           FROM tokens WHERE id = ?`,
        )
        .get(tokenId);
      if (!tok) return { error: 'UNKNOWN_TOKEN' as const, message: 'token not found' };
      if (tok.owner_miner_id !== fromId) {
        return { error: 'NOT_OWNER' as const, message: 'sender does not own this token' };
      }
      if (tok.state !== 'VALID') {
        return { error: 'TOKEN_SPENT' as const, message: 'token is not valid' };
      }
      // Transfer = retarget ownership. The server's original mint signature
      // still proves the token was legitimately minted; we don't re-sign on
      // transfer because the ledger event chain records the custody change.
      db.prepare("UPDATE tokens SET owner_miner_id = ? WHERE id = ?").run(toId, tokenId);
      const now = Date.now();
      db.prepare(
        `INSERT INTO ledger_events(ts_ms, kind, token_id, from_miner_id, to_miner_id, value_base_units)
         VALUES(?, 'TRANSFER', ?, ?, ?, ?)`,
      ).run(now, tokenId, fromId, toId, tok.value_base_units);
      return { ok: true as const, token_id: tokenId, from: fromId, to: toId };
    });

    const result = tx();
    if ('error' in result) {
      const status = result.error === 'UNKNOWN_TOKEN' || result.error === 'UNKNOWN_RECIPIENT' ? 404
        : result.error === 'NOT_OWNER' ? 403 : 409;
      return res.status(status).json(result);
    }
    return res.json(result);
  });

  // -----------------------------------------------------------------------
  // GET /balance/:miner_id

  r.get('/balance/:miner_id', (req: Request, res: Response) => {
    const minerId = req.params.miner_id;
    const miner = getMiner.get(minerId);
    if (!miner) return res.status(404).json({ error: 'UNKNOWN_MINER', message: 'no such miner' });
    const tokens = db
      .prepare<[string], TokenRow>(
        `SELECT id, owner_miner_id, value_base_units, issued_at_ms, server_sig_hex, state
         FROM tokens WHERE owner_miner_id = ? AND state = 'VALID'
         ORDER BY issued_at_ms DESC`,
      )
      .all(minerId);
    let total = 0n;
    for (const t of tokens) total += BigInt(t.value_base_units);
    return res.json({
      miner_id: minerId,
      token_count: tokens.length,
      total_base_units: total.toString(),
      tokens,
    });
  });

  // -----------------------------------------------------------------------
  // GET /ledger

  r.get('/ledger', (_req: Request, res: Response) => {
    const events = db
      .prepare<[], LedgerEventRow>(
        `SELECT id, ts_ms, kind, token_id, from_miner_id, to_miner_id, value_base_units
         FROM ledger_events ORDER BY id DESC LIMIT 100`,
      )
      .all();
    return res.json({ events });
  });

  // -----------------------------------------------------------------------
  // GET /  (simple status page)

  r.get('/', (_req, res) => {
    const stats = db.prepare(
      `SELECT
         (SELECT COUNT(*) FROM miners) AS miners,
         (SELECT COUNT(*) FROM tokens) AS tokens,
         (SELECT COUNT(*) FROM ledger_events) AS events,
         (SELECT COALESCE(SUM(CAST(value_base_units AS INTEGER)), 0) FROM tokens WHERE state='VALID') AS supply`,
    ).get();
    res.json({
      service: 'rpow',
      difficulty_bits: config.difficultyBits,
      reward_base_units: config.rewardBaseUnits.toString(),
      server_public_key_hex: server.publicKeyHex,
      stats,
    });
  });

  return r;
}
