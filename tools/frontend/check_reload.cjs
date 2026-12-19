// Sign in, reload, and check the session survives (refresh cookie sent, /auth/refresh 200).
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const ctx = await b.newContext({ viewport: { width: 1300, height: 800 } });
  // A cookie left by an older build at another path (what a long-used browser profile carries).
  if (process.argv[2] === 'stale') await ctx.addCookies([{ name: '__Secure-krn_rt', value: 'stale-from-old-build', domain: 'localhost', path: '/', secure: true, httpOnly: true, sameSite: 'Strict' }]);
  const p = await ctx.newPage();
  const log = [];
  p.on('response', (r) => { if (r.url().includes('/auth/')) log.push(`${r.status()} ${r.request().method()} ${r.url().split('/api/')[1]}`); });
  p.on('request', (r) => { if (r.url().includes('/auth/refresh')) log.push(`  sent cookie header: ${(r.headers()['cookie'] || '(none)').slice(0, 80)}`); });
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 180000 });
  await p.getByText('nldc.analyst', { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  await p.waitForSelector('[data-testid="wall"]', { timeout: 120000 });
  const cookies = await ctx.cookies();
  log.push('cookies after sign-in: ' + cookies.map((c) => `${c.name} path=${c.path} secure=${c.secure} sameSite=${c.sameSite} domain=${c.domain}`).join(' | '));
  await p.reload({ waitUntil: 'load' });
  await p.waitForTimeout(8000);
  log.push('url after reload: ' + p.url());
  console.log(log.join('\n'));
  await b.close();
})();
