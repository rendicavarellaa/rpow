import { sha256 } from '@noble/hashes/sha256';

/**
 * Count the number of trailing zero *bits* in a byte digest, scanning from
 * the last byte backwards. This matches the rpow2 / hashcash convention:
 * harder problems require more zero bits.
 */
export function trailingZeroBits(digest: Uint8Array): number {
  let bits = 0;
  for (let i = digest.length - 1; i >= 0; i--) {
    const b = digest[i];
    if (b === 0) {
      bits += 8;
      continue;
    }
    // count trailing zero bits in this byte
    let n = 0;
    while (((b >> n) & 1) === 0) n++;
    return bits + n;
  }
  return bits;
}

/**
 * Encode a bigint nonce as 8 little-endian bytes.
 */
export function encodeNonceLE(nonce: bigint, out?: Uint8Array, offset = 0): Uint8Array {
  const buf = out ?? new Uint8Array(8);
  let x = nonce;
  for (let i = 0; i < 8; i++) {
    buf[offset + i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return buf;
}

/**
 * Check whether a given nonce solves the PoW challenge. The hash input is
 * `nonce_prefix || 8-byte-LE(nonce)` and the digest must have at least
 * `difficultyBits` trailing zero bits.
 */
export function verifySolution(
  noncePrefix: Uint8Array,
  nonce: bigint,
  difficultyBits: number,
): boolean {
  const buf = new Uint8Array(noncePrefix.length + 8);
  buf.set(noncePrefix, 0);
  encodeNonceLE(nonce, buf, noncePrefix.length);
  const digest = sha256(buf);
  return trailingZeroBits(digest) >= difficultyBits;
}

/**
 * Expected number of SHA-256 evaluations to solve a challenge at the given
 * difficulty. Useful for ETA estimates and difficulty tuning.
 */
export function expectedHashes(difficultyBits: number): number {
  return Math.pow(2, difficultyBits);
}
