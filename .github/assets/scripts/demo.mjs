// Records the README walkthrough (demo.webm) and the feature screenshots against a running rdockr.
// Env: RDOCKR_URL, SETUP_TOKEN, ASSETS (output dir). Run via demo.sh, which provides all three.
import { chromium } from 'playwright';

const url = process.env.RDOCKR_URL ?? 'http://localhost:9000';
const assets = process.env.ASSETS;
const size = { width: 1920, height: 1080 };
const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: size, recordVideo: { dir: `${assets}/video`, size } });
// Recorded video has no pointer: draw one that follows the mouse.
await ctx.addInitScript(() => addEventListener('DOMContentLoaded', () => {
  const c = document.createElement('div');
  c.style.cssText = 'position:fixed;z-index:99999;left:0;top:0;width:18px;height:18px;pointer-events:none;' +
    'background:url("data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 18 18%27%3E%3Cpath d=%27M1 1l6 16 2-7 7-2z%27 fill=%27white%27 stroke=%27black%27/%3E%3C/svg%3E")';
  document.body.append(c);
  addEventListener('mousemove', (e) => { c.style.transform = `translate(${e.clientX}px,${e.clientY}px)`; });
}));
const page = await ctx.newPage();
const pause = (ms) => page.waitForTimeout(ms);
async function go(sel) {
  const el = page.locator(sel).first();
  const b = await el.boundingBox();
  await page.mouse.move(b.x + Math.min(40, b.width / 2), b.y + b.height / 2, { steps: 15 });
  await el.click();
  await page.waitForLoadState('networkidle');
}
// Sidebar link; opens its collapsed group first.
async function nav(path) {
  const a = `a[href="#${path}"]`, sel = `nav ${a}`;
  if (!(await page.locator(sel).first().isVisible())) await go(`nav li.grp:has(${a}) > button.grp-btn`);
  await go(sel);
}
const shot = (name) => page.screenshot({ path: `${assets}/screenshots/${name}.png` });

await page.goto(url);
await page.waitForSelector('form.auth-card');
const inputs = page.locator('form.auth-card input');
await inputs.nth(1).pressSequentially('averylongpassword', { delay: 25 });
await inputs.nth(2).fill('averylongpassword');
await inputs.nth(3).fill(process.env.SETUP_TOKEN);
await go('form.auth-card button[type=submit]');
await page.waitForSelector('main h1');
await pause(1800); await shot('dashboard');
await nav('/containers'); await pause(1800); await shot('containers');
await go('main a[href^="#/containers/"]:has-text("web")'); await pause(1500); await shot('container');
await nav('/stacks'); await pause(1200);
await nav('/images'); await pause(1500); await shot('images');
await nav('/environments'); await pause(1500); await shot('environments');
await nav('/users'); await pause(1500); await shot('users');
await ctx.close();
await browser.close();
