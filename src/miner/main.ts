import { loadOrCreateIdentity, signHex } from './identity.js';
import { makeClient, ApiError } from './client.js';
import { mine } from './mine.js';
import { challengeSigningMessage, mintSigningMessage } from '../shared/protocol.js';

async function main() {
  const serverUrl = process.env.RPOW_SERVER ?? 'http://localhost:8787';
  const identityPath = process.env.RPOW_IDENTITY ?? './.miner-identity.json';
  const maxMints = process.env.RPOW_MAX_MINTS ? parseInt(process.env.RPOW_MAX_MINTS, 10) : Infinity;

  const identity = await loadOrCreateIdentity(identityPath);
  const client = makeClient(serverUrl);

  console.log(`[miner] server: ${serverUrl}`);
  console.log(`[miner] identity: ${identityPath}`);
  console.log(`[miner] pubkey:   ${identity.publicKeyHex}`);

  const reg = await client.register(identity.publicKeyHex);
  console.log(`[miner] miner_id: ${reg.miner_id} (${reg.already_registered ? 'existing' : 'newly registered'})`);

  let totalMints = 0;
  let totalHashes = 0n;
  const startedAt = performance.now();

  while (totalMints < maxMints) {
    // Request a challenge. Signed timestamp authenticates the request.
    const tsMs = Date.now();
    const chSig = signHex(identity, challengeSigningMessage(reg.miner_id, tsMs));
    let challenge;
    try {
      challenge = await client.challenge(reg.miner_id, tsMs, chSig);
    } catch (e) {
      if (e instanceof ApiError) {
        console.error(`[miner] /challenge failed: ${e.message}`);
        await sleep(1000);
        continue;
      }
      throw e;
    }
    console.log(
      `[miner] challenge ${challenge.challenge_id.slice(0, 8)}… difficulty=${challenge.difficulty_bits} bits`,
    );

    // Solve locally.
    const t0 = performance.now();
    const solution = mine(challenge.nonce_prefix_hex, challenge.difficulty_bits, {
      onProgress: (hashes, elapsedMs) => {
        const rate = Number(hashes) / (elapsedMs / 1000);
        process.stdout.write(`  ... ${formatNum(Number(hashes))} hashes  ${formatNum(rate)} H/s\r`);
      },
    });
    const dt = performance.now() - t0;
    totalHashes += solution.hashes;
    process.stdout.write('\n');
    console.log(
      `[miner] solved nonce=${solution.solutionNonce} in ${Math.round(dt)}ms (${formatNum(Number(solution.hashes) / (dt / 1000))} H/s)`,
    );

    // Submit.
    const mintSig = signHex(
      identity,
      mintSigningMessage(reg.miner_id, challenge.challenge_id, solution.solutionNonce.toString()),
    );
    try {
      const mintRes = await client.mint(
        reg.miner_id,
        challenge.challenge_id,
        solution.solutionNonce.toString(),
        mintSig,
      );
      totalMints++;
      console.log(
        `[miner] minted token ${mintRes.token.id}  value=${mintRes.reward_base_units}  (total mints: ${totalMints})`,
      );
    } catch (e) {
      if (e instanceof ApiError) {
        console.error(`[miner] /mint failed: ${e.message}`);
        await sleep(500);
        continue;
      }
      throw e;
    }
  }

  const totalElapsed = (performance.now() - startedAt) / 1000;
  const bal = await client.balance(reg.miner_id);
  console.log('----------------------------------------------------------------');
  console.log(`[miner] done: ${totalMints} mints in ${totalElapsed.toFixed(1)}s`);
  console.log(`[miner] avg  : ${formatNum(Number(totalHashes) / totalElapsed)} H/s`);
  console.log(`[miner] balance: ${bal.total_base_units} base units across ${bal.token_count} tokens`);
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function formatNum(n: number): string {
  if (!Number.isFinite(n)) return '∞';
  if (n >= 1e9) return (n / 1e9).toFixed(2) + 'G';
  if (n >= 1e6) return (n / 1e6).toFixed(2) + 'M';
  if (n >= 1e3) return (n / 1e3).toFixed(2) + 'k';
  return n.toFixed(0);
}

main().catch((err) => {
  console.error('[miner] fatal:', err);
  process.exit(1);
});
