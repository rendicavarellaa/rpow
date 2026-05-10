import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import type Database from 'better-sqlite3';
import { toHex, fromHex } from '../shared/hex.js';

// @noble/ed25519 v2 is sync-capable as long as sha512 is plugged in via
// etc.sha512Sync. This line must run before any sync sign/verify call.
ed.etc.sha512Sync = (...messages: Uint8Array[]): Uint8Array => {
  const h = sha512.create();
  for (const m of messages) h.update(m);
  return h.digest();
};

export interface ServerIdentity {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
  publicKeyHex: string;
}

export async function loadOrCreateServerIdentity(db: Database.Database): Promise<ServerIdentity> {
  const row = db.prepare('SELECT private_key_hex, public_key_hex FROM server_identity WHERE id=1').get() as
    | { private_key_hex: string; public_key_hex: string }
    | undefined;
  if (row) {
    return {
      privateKey: fromHex(row.private_key_hex),
      publicKey: fromHex(row.public_key_hex),
      publicKeyHex: row.public_key_hex,
    };
  }
  const priv = ed.utils.randomPrivateKey();
  const pub = await ed.getPublicKeyAsync(priv);
  db.prepare(
    'INSERT INTO server_identity(id, private_key_hex, public_key_hex) VALUES(1, ?, ?)',
  ).run(toHex(priv), toHex(pub));
  return { privateKey: priv, publicKey: pub, publicKeyHex: toHex(pub) };
}
