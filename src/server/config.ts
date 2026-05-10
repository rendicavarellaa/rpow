export interface ServerConfig {
  port: number;
  dbPath: string;
  difficultyBits: number;
  rewardBaseUnits: bigint;
  challengeTtlMs: number;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const port = parseInt(env.PORT ?? '8787', 10);
  const difficultyBits = parseInt(env.DIFFICULTY_BITS ?? '18', 10);
  if (!Number.isFinite(difficultyBits) || difficultyBits < 1 || difficultyBits > 40) {
    throw new Error(`DIFFICULTY_BITS must be between 1 and 40 (got ${env.DIFFICULTY_BITS})`);
  }
  const rewardBaseUnits = BigInt(env.REWARD_BASE_UNITS ?? '100');
  const challengeTtlMs = parseInt(env.CHALLENGE_TTL_MS ?? '300000', 10);
  const dbPath = env.RPOW_DB_PATH ?? './data/rpow.sqlite';
  return { port, dbPath, difficultyBits, rewardBaseUnits, challengeTtlMs };
}
