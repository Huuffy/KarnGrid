// Render brand SVGs to PNG app icons + a preview sheet using Playwright (system Edge). Run from frontend/:
//   node ../tools/frontend/render_brand.cjs
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
const fs = require('fs');
const path = require('path');
const B = path.resolve(__dirname, '../../frontend/assets/brand');
const A = path.resolve(__dirname, '../../frontend/assets');
(async () => {
  const browser = await chromium.launch({ channel: 'msedge' });
  const page = await browser.newPage({ deviceScaleFactor: 1 });
  const shot = async (svgFile, out, w, h, bg = 'transparent', pad = 0) => {
    const svg = fs.readFileSync(path.join(B, svgFile), 'utf8');
    await page.setViewportSize({ width: w, height: h });
    await page.setContent(`<html><body style="margin:0;background:${bg};display:flex;align-items:center;justify-content:center;width:${w}px;height:${h}px">
      <div style="width:${w - 2 * pad}px;height:${h - 2 * pad}px">${svg.replace(/width="\d+" height="\d+"/, 'width="100%" height="100%"')}</div></body></html>`);
    await page.screenshot({ path: out, omitBackground: bg === 'transparent' });
  };
  await shot('karn-icon.svg', path.join(A, 'icon.png'), 1024, 1024);
  await shot('karn-icon.svg', path.join(A, 'favicon.png'), 48, 48);
  await shot('karn-mark.svg', path.join(A, 'splash-icon.png'), 512, 512, 'transparent', 40);
  await shot('karn-mark.svg', path.join(A, 'android-icon-foreground.png'), 432, 432, 'transparent', 110);
  await shot('karn-mark.svg', path.join(A, 'android-icon-monochrome.png'), 432, 432, 'transparent', 110);
  await shot('karn-logo-dark.svg', path.join(B, 'preview-dark.png'), 1080, 400, '#0D1B2A', 40);
  await shot('karn-logo-light.svg', path.join(B, 'preview-light.png'), 1080, 400, '#F4F7FA', 40);
  await shot('karn-icon.svg', path.join(B, 'preview-icon.png'), 256, 256);
  await browser.close();
  console.log('rendered');
})();
