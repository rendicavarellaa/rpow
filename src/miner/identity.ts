import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { toHex, fromHex } from '../shared/hex.js';

// Plug sha512 into @noble/ed25519 v2 so sync sign()/verify() works.
ed.etc.sha512Sync = (...messages: Uint8Array[]): Uint8Array => {
  const h = sha512.create();
  for (const m of messages) h.update(m);
  return h.digest();
};

export interface MinerIdentity {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
  publicKeyHex: string;
}

export async function loadOrCreateIdentity(path: string): Promise<MinerIdentity> {
  if (existsSync(path)) {
    const raw = JSON.parse(readFileSync(path, 'utf8')) as { private_key_hex: string; public_key_hex: string };
    return {
      privateKey: fromHex(raw.private_key_hex),
      publicKey: fromHex(raw.public_key_hex),
      publicKeyHex: raw.public_key_hex,
    };
  }
  const priv = ed.utils.randomPrivateKey();
  const pub = await ed.getPublicKeyAsync(priv);
  const publicKeyHex = toHex(pub);
  writeFileSync(
    path,
    JSON.stringify({ private_key_hex: toHex(priv), public_key_hex: publicKeyHex }, null, 2),
    { mode: 0o600 },
  );
  return { privateKey: priv, publicKey: pub, publicKeyHex };
}

export function signHex(identity: MinerIdentity, message: string): string {
  const sig = ed.sign(new TextEncoder().encode(message), identity.privateKey);
  return toHex(sig);
}
