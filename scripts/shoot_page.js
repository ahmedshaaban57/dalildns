// Takes the pictures of the page for the guides and the README. Run it inside
// the simulated home network, so the servers and websites look like real ones:
//
//   make build && PAGE="node $PWD/scripts/shoot_page.js" lab/vpn-lab.sh off-public
//
// Writes how-to-use/images/{en,ar}-*.png and docs/screenshots/*.png.
const path = require('path');
const { chromium } = require('playwright');

const root = path.join(__dirname, '..');
const guide = (n) => path.join(root, 'how-to-use', 'images', n + '.png');
const readme = (n) => path.join(root, 'docs', 'screenshots', n + '.png');

(async () => {
  const browser = await chromium.launch();
  for (const lang of ['en', 'ar']) {
    const page = await browser.newPage({ locale: lang === 'ar' ? 'ar-EG' : 'en-US', viewport: { width: 1100, height: 800 }, deviceScaleFactor: 1.5 });
    const shot = async (name, sel, extra) => {
      await page.mouse.move(0, 0);
      await page.evaluate(() => document.activeElement && document.activeElement.blur());
      const o = { path: guide(`${lang}-${name}`) };
      await (sel ? page.locator(sel).first().screenshot(o) : page.screenshot({ ...o, fullPage: true }));
      if (extra) await page.screenshot({ path: readme(extra), fullPage: true });
    };
    const done = () => page.waitForSelector('#view-result:not([hidden]) .verdict', { timeout: 60000 });
    await page.goto('http://127.0.0.1:9553/');
    await page.waitForSelector('.srv');
    await page.click('#clear');
    await page.fill('#site', 'google.com github.com facebook.com news-site.com');
    await page.press('#site', 'Enter');
    await shot('1-setup', null, lang === 'en' && 'setup');
    await page.click('#go');
    await page.waitForSelector('#live .cell.p-ok');
    await shot('2-running');
    await done();
    await shot('3-fine', null, lang === 'en' && 'fine');
    await page.locator('.acts button').nth(1).click();
    await page.click('#practice');
    await done();
    await shot('4-problems', null, lang === 'en' ? 'problems' : 'arabic');
    await shot('5-servers', '.srvs');
    await page.click('#tab-all');
    await shot('6-answers', '#panel');
    await page.locator('button.cell').nth(2).click();
    await shot('7-details', '#dlg');
    await page.keyboard.press('Escape');
    await page.click('#tab-exp');
    await page.locator('.finding details > summary').first().click();
    await shot('8-expert', '.finding');
    await page.click('#tab-words');
    await shot('9-words', '.words');
    await page.click('#tab-all');
    await page.click('#theme');
    await shot('10-dark', null, lang === 'en' && 'answers-dark');
    await page.close();
  }
  await browser.close();
})();
