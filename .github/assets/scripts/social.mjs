// Renders .github/social-preview.png (1280x640) from the static end frame of banner-dark.svg.
// Optional args: extra SVG names to snapshot into PREVIEW_DIR (used to check end frames).
import { chromium } from 'playwright';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const assets = process.env.ASSETS ?? fileURLToPath(new URL('..', import.meta.url));
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 640 }, reducedMotion: 'reduce' });
const banner = readFileSync(`${assets}banner-dark.svg`, 'utf8');
await page.setContent(`<body style="margin:0;background:#14161b;display:grid;place-items:center;height:640px">${banner}</body>`);
await page.screenshot({ path: `${assets}../social-preview.png` });
for (const name of process.argv.slice(2)) {
  await page.setContent(`<body style="margin:0">${readFileSync(`${assets}${name}`, 'utf8')}</body>`);
  await page.locator('svg').screenshot({ path: `${process.env.PREVIEW_DIR}/${name}.png` });
}
await browser.close();
