/**
 * Canonical message strings that a miner must sign with its Ed25519 key for
 * each mutating request. The server reconstructs the same string and verifies
 * against the stored public key.
 *
 * Keeping these in one place makes it impossible for the client and server
 * to drift on the signing preimage.
 */

export function challengeSigningMessage(minerId: string, timestampMs: number): string {
  return `rpow/challenge\n${minerId}\n${timestampMs}`;
}

export function mintSigningMessage(
  minerId: string,
  challengeId: string,
  solutionNonce: string,
): string {
  return `rpow/mint\n${minerId}\n${challengeId}\n${solutionNonce}`;
}

export function sendSigningMessage(
  fromMinerId: string,
  tokenId: string,
  toMinerId: string,
): string {
  return `rpow/send\n${fromMinerId}\n${tokenId}\n${toMinerId}`;
}

/**
 * Canonical token payload the server signs with its own Ed25519 key when a
 * mint succeeds. Returned to the miner as proof of ownership.
 */
export function tokenSigningPayload(t: {
  id: string;
  owner_miner_id: string;
  value_base_units: string;
  issued_at_ms: number;
}): string {
  return `rpow/token\n${t.id}\n${t.owner_miner_id}\n${t.value_base_units}\n${t.issued_at_ms}`;
}

/** Window within which a /challenge request signature is considered fresh. */
export const CHALLENGE_SIG_FRESHNESS_MS = 60_000;
