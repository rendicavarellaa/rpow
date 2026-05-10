import Database from 'better-sqlite3';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

export interface MinerRow {
  id: string;
  public_key_hex: string;
  registered_at_ms: number;
}

export interface ChallengeRow {
  id: string;
  miner_id: string;
  nonce_prefix_hex: string;
  difficulty_bits: number;
  issued_at_ms: number;
  expires_at_ms: number;
  claimed_at_ms: number | null;
}

export interface TokenRow {
  id: string;
  owner_miner_id: string;
  value_base_units: string; // stored as text to preserve bigint precision
  issued_at_ms: number;
  server_sig_hex: string;
  state: 'VALID' | 'SPENT';
}

export interface LedgerEventRow {
  id: number;
  ts_ms: number;
  kind: 'MINT' | 'TRANSFER';
  token_id: string;
  from_miner_id: string | null;
  to_miner_id: string;
  value_base_units: string;
}

export function openDb(path: string): Database.Database {
  mkdirSync(dirname(path), { recursive: true });
  const db = new Database(path);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.exec(`
    CREATE TABLE IF NOT EXISTS miners (
      id                TEXT PRIMARY KEY,
      public_key_hex    TEXT NOT NULL UNIQUE,
      registered_at_ms  INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS challenges (
      id                 TEXT PRIMARY KEY,
      miner_id           TEXT NOT NULL REFERENCES miners(id),
      nonce_prefix_hex   TEXT NOT NULL,
      difficulty_bits    INTEGER NOT NULL,
      issued_at_ms       INTEGER NOT NULL,
      expires_at_ms      INTEGER NOT NULL,
      claimed_at_ms      INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_challenges_miner
      ON challenges(miner_id, claimed_at_ms);

    CREATE TABLE IF NOT EXISTS tokens (
      id                 TEXT PRIMARY KEY,
      owner_miner_id     TEXT NOT NULL REFERENCES miners(id),
      value_base_units   TEXT NOT NULL,
      issued_at_ms       INTEGER NOT NULL,
      server_sig_hex     TEXT NOT NULL,
      state              TEXT NOT NULL CHECK (state IN ('VALID','SPENT'))
    );
    CREATE INDEX IF NOT EXISTS idx_tokens_owner ON tokens(owner_miner_id, state);

    CREATE TABLE IF NOT EXISTS ledger_events (
      id                 INTEGER PRIMARY KEY AUTOINCREMENT,
      ts_ms              INTEGER NOT NULL,
      kind               TEXT NOT NULL CHECK (kind IN ('MINT','TRANSFER')),
      token_id           TEXT NOT NULL,
      from_miner_id      TEXT,
      to_miner_id        TEXT NOT NULL,
      value_base_units   TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_ledger_ts ON ledger_events(ts_ms DESC);

    CREATE TABLE IF NOT EXISTS server_identity (
      id                 INTEGER PRIMARY KEY CHECK (id = 1),
      private_key_hex    TEXT NOT NULL,
      public_key_hex     TEXT NOT NULL
    );
  `);
  return db;
}
