import { sha256 } from '@noble/hashes/sha256';
import { encodeNonceLE, trailingZeroBits } from '../shared/pow.js';
import { fromHex } from '../shared/hex.js';

export interface MineResult {
  solutionNonce: bigint;
  hashes: bigint;
  elapsedMs: number;
}

export interface MineOptions {
  onProgress?: (hashes: bigint, elapsedMs: number) => void;
  progressIntervalMs?: number;
}

/**
 * Brute-force PoW miner. Identical algorithm to the rpow2 browser worker:
 *   for n in 0, 1, 2, ...:
 *     digest = sha256(nonce_prefix || 8_byte_le(n))
 *     if trailing_zero_bits(digest) >= difficulty_bits: return n
 *
 * Returned `hashes` counts every sha256 invocation including the winning one.
 */
export function mine(
  noncePrefixHex: string,
  difficultyBits: number,
  opts: MineOptions = {},
): MineResult {
  const prefix = fromHex(noncePrefixHex);
  const buf = new Uint8Array(prefix.length + 8);
  buf.set(prefix, 0);

  const progressEvery = BigInt(0xffff); // ~65k hashes per progress check
  const progressIntervalMs = opts.progressIntervalMs ?? 1000;

  const startedAt = performance.now();
  let lastProgressAt = startedAt;
  let count = 0n;
  let nonce = 0n;

  for (;;) {
    encodeNonceLE(nonce, buf, prefix.length);
    const digest = sha256(buf);
    if (trailingZeroBits(digest) >= difficultyBits) {
      return { solutionNonce: nonce, hashes: count + 1n, elapsedMs: performance.now() - startedAt };
    }
    nonce++;
    count++;
    if ((count & progressEvery) === 0n) {
      const now = performance.now();
      if (now - lastProgressAt >= progressIntervalMs) {
        opts.onProgress?.(count, now - startedAt);
        lastProgressAt = now;
      }
    }
  }
}
