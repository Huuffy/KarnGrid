// Runs the Playwright suite in e2e/playwright with the frontend's node_modules on NODE_PATH,
// so the specs (outside frontend/) can import @playwright/test without a second install.
// Usage (from frontend/): npm run e2e   — builds nothing; run `npx expo export -p web` first.
const { spawnSync } = require('node:child_process');
const path = require('node:path');

const root = path.resolve(__dirname, '..', '..');
const nodeModules = path.join(root, 'frontend', 'node_modules');
const cli = path.join(nodeModules, '@playwright', 'test', 'cli.js');
const config = path.join(root, 'e2e', 'playwright', 'playwright.config.ts');

const r = spawnSync(process.execPath, [cli, 'test', '-c', config, ...process.argv.slice(2)], {
  stdio: 'inherit',
  cwd: path.join(root, 'e2e', 'playwright'),
  env: { ...process.env, NODE_PATH: nodeModules },
});
process.exit(r.status ?? 1);
