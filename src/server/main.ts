import express from 'express';
import { loadConfig } from './config.js';
import { openDb } from './db.js';
import { loadOrCreateServerIdentity } from './identity.js';
import { buildRoutes } from './routes.js';

async function main() {
  const config = loadConfig();
  const db = openDb(config.dbPath);
  const identity = await loadOrCreateServerIdentity(db);

  const app = express();
  app.use(express.json({ limit: '64kb' }));
  app.use(buildRoutes(db, config, identity));

  app.listen(config.port, '0.0.0.0', () => {
    console.log(`[rpow] listening on http://0.0.0.0:${config.port}`);
    console.log(`[rpow] difficulty=${config.difficultyBits} bits, reward=${config.rewardBaseUnits} base units/mint`);
    console.log(`[rpow] server pubkey: ${identity.publicKeyHex}`);
    console.log(`[rpow] db: ${config.dbPath}`);
  });
}

main().catch((err) => {
  console.error('[rpow] fatal:', err);
  process.exit(1);
});
