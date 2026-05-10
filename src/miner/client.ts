/** Tiny typed wrapper around the rpow server HTTP API. */

export interface ChallengeResponse {
  challenge_id: string;
  nonce_prefix_hex: string;
  difficulty_bits: number;
  expires_at_ms: number;
}

export interface MintResponse {
  token: {
    id: string;
    owner_miner_id: string;
    value_base_units: string;
    issued_at_ms: number;
    server_sig_hex: string;
  };
  reward_base_units: string;
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(`${code}: ${message}`);
  }
}

async function post<T>(baseUrl: string, path: string, body: unknown): Promise<T> {
  const res = await fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  const json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  if (!res.ok) {
    throw new ApiError(
      res.status,
      String(json.error ?? 'HTTP_ERROR'),
      String(json.message ?? res.statusText),
    );
  }
  return json as T;
}

async function get<T>(baseUrl: string, path: string): Promise<T> {
  const res = await fetch(`${baseUrl}${path}`);
  const text = await res.text();
  const json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  if (!res.ok) {
    throw new ApiError(
      res.status,
      String(json.error ?? 'HTTP_ERROR'),
      String(json.message ?? res.statusText),
    );
  }
  return json as T;
}

export function makeClient(baseUrl: string) {
  return {
    register: (publicKeyHex: string) =>
      post<{ miner_id: string; already_registered: boolean }>(baseUrl, '/register', { public_key_hex: publicKeyHex }),
    challenge: (minerId: string, timestampMs: number, signatureHex: string) =>
      post<ChallengeResponse>(baseUrl, '/challenge', {
        miner_id: minerId,
        timestamp_ms: timestampMs,
        signature_hex: signatureHex,
      }),
    mint: (minerId: string, challengeId: string, solutionNonce: string, signatureHex: string) =>
      post<MintResponse>(baseUrl, '/mint', {
        miner_id: minerId,
        challenge_id: challengeId,
        solution_nonce: solutionNonce,
        signature_hex: signatureHex,
      }),
    balance: (minerId: string) =>
      get<{
        miner_id: string;
        token_count: number;
        total_base_units: string;
        tokens: Array<{ id: string; value_base_units: string; issued_at_ms: number }>;
      }>(baseUrl, `/balance/${minerId}`),
    ledger: () =>
      get<{
        events: Array<{
          id: number;
          ts_ms: number;
          kind: 'MINT' | 'TRANSFER';
          token_id: string;
          from_miner_id: string | null;
          to_miner_id: string;
          value_base_units: string;
        }>;
      }>(baseUrl, '/ledger'),
  };
}
