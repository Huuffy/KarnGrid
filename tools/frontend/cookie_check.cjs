const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const ctx = await b.newContext();
  const p = await ctx.newPage();
  const log = [];
  p.on('response', (r) => { if (r.url().includes('/identity/auth/')) log.push(`${r.status()} ${r.request().method()} ${r.url().replace('http://localhost:8000/api','')}`); });
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'networkidle' });
  await p.getByText('nldc.analyst').first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  await p.waitForSelector('[data-testid="wall"]', { timeout: 60000 });
  console.log('cookies after login:', (await ctx.cookies()).map((c) => `${c.name} path=${c.path} secure=${c.secure} ss=${c.sameSite}`));
  await p.reload({ waitUntil: 'networkidle' });
  await p.waitForTimeout(4000);
  console.log('after reload url:', p.url());
  console.log(log.join('\n'));
  await b.close();
})();
