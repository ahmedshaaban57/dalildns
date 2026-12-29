// Opens the real page in a real browser and uses every screen, button, message
// and tab, in both languages and themes, on a computer screen and a phone.
//
//   node tests/page/page.js [PROGRAM] [PICTURE_DIR]      needs Playwright
//   AXE=/path/to/axe.min.js also runs the axe accessibility rules
//
// Only the practice servers and closed ports on this computer are asked.
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const { domainToASCII, domainToUnicode } = require('url');
const { chromium } = require('playwright');

const program = process.argv[2] || path.join(__dirname, '..', '..', 'bin', 'dnsrel');
const pictures = process.argv[3];
let passed = 0;
const failed = [];
function ok(cond, what) { if (cond) passed++; else { failed.push(what); console.log('FAIL', what); } }

// Each language gets its own copy of the program: one copy runs one check at a time.
async function language(browser, lang, port) {
  const url = `http://127.0.0.1:${port}/`;
  const gui = spawn(program, ['gui', '-listen', `127.0.0.1:${port}`, '-open=false'], { stdio: 'ignore' });
  try {
    await new Promise((r) => setTimeout(r, 1000));
    await everyButton(browser, url, lang);
    for (const theme of ['light', 'dark']) for (const width of [1280, 390, 320]) await layout(browser, url, lang, theme, width);
    await programGone(browser, url, lang, gui);
  } finally { gui.kill(); }
}

(async () => {
  const browser = await chromium.launch();
  try {
    await Promise.all([language(browser, 'en', 9560), language(browser, 'ar', 9561)]);
  } finally { await browser.close(); }
  console.log(`${passed} checks passed, ${failed.length} failed`);
  process.exit(failed.length ? 1 : 0);
})();

async function open(browser, url, lang, theme, width) {
  const ctx = await browser.newContext({ locale: lang === 'ar' ? 'ar-EG' : 'en-US', colorScheme: theme, viewport: { width, height: 900 }, acceptDownloads: true });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => ok(false, `${lang}: script error ${e}`));
  page.on('console', (m) => { if (m.type() === 'error' && !/status of 4|ERR_CONNECTION/.test(m.text())) ok(false, `${lang}: console ${m.text()}`); });
  page.on('request', (r) => { if (!r.url().startsWith(url)) ok(false, `${lang}: the page asked ${r.url()}`); });
  await page.goto(url);
  await page.waitForSelector('.srv');
  return { ctx, page, T: await page.evaluate((l) => window.TEXT[l], lang) };
}
const text = (page, sel) => page.locator(sel).innerText();
const fill = (s, v) => s.replace(/\{(\w+)\}/g, (_, k) => v[k]);

async function practice(page) {
  await page.click('#practice');
  await page.waitForSelector('#view-result .verdict', { timeout: 30000 });
}

async function everyButton(browser, url, lang) {
  const { ctx, page, T } = await open(browser, url, lang, 'light', 1280);
  const is = async (sel, want, what) => ok((await text(page, sel)).replace(/[\u2066-\u2069]/g, '').includes(want), `${lang}: ${what}: "${await text(page, sel)}", want "${want}"`);
  ok(await page.evaluate(() => document.documentElement.dir) === (lang === 'ar' ? 'rtl' : 'ltr'), `${lang}: direction`);
  await is('#view-setup h1', T.title, 'title');
  ok(/ \d+\.\d+\.\d+/.test(await text(page, '.ver')), `${lang}: version in the footer`);

  // Websites
  const chips = () => page.locator('#chips .chip').count();
  const popular = await chips();
  ok(popular > 3, `${lang}: ready websites`);
  await page.click('#chips .chip button');
  ok(await chips() === popular - 1, `${lang}: remove one website`);
  await page.click('#clear');
  await is('#chips', T.noSites, 'no websites');
  await page.click('#go');
  await is('#error', T.eNames, 'check without websites');
  await page.click('#common');
  ok(await chips() === popular, `${lang}: popular websites`);
  await page.click('#clear');
  for (const [typed, n] of [['https://Example.com/path?x=1', 1], ['a.com, b.com c.com', 4], ['a.com', 4], ['موقع.مصر', 5]]) {
    await page.fill('#site', typed);
    await page.press('#site', 'Enter');
    ok(await chips() === n, `${lang}: adding "${typed}" gives ${n} websites`);
  }
  ok((await text(page, '#chips')).includes('موقع.مصر'), `${lang}: Arabic website name in Arabic letters`);
  for (const bad of ['bad_name!', '-x.com', '<img src=x onerror=alert(1)>']) {
    await page.fill('#site', bad);
    await page.click('#addsite button');
    ok((await text(page, '#error')).length > 10 && await chips() === 5, `${lang}: refuses "${bad}"`);
  }
  // Node's own decoder says what the letters are. Names in other alphabets, mixed
  // or broken ones stay coded, because they can imitate a known site.
  await page.click('#clear');
  const arabic = ['موقع.وزارة-الاتصالات.مصر', 'السعودية', 'قطر.com', 'اختبار٣.مصر', 'بنك-القاهرة-والإسكندرية-للاختبار-الطويل.مصر', 'ا.مصر'];
  const coded = ['xn--pple-43d.com', 'xn--bcher-kva.example', 'xn--a.com', 'xn--99999999.com', 'xn--mgb.xn--', 'xn--fiqs8s'];
  for (const n of arabic) {
    await page.click('#clear');
    await page.fill('#site', domainToASCII(n));
    await page.press('#site', 'Enter');
    const shown = (await text(page, '#chips .chip bdi')).replace(/[\u2066-\u2069]/g, '');
    ok(shown === domainToUnicode(domainToASCII(n)) && !shown.includes('xn--'), `${lang}: ${n} shows as "${shown}"`);
  }
  for (const n of coded) {
    await page.click('#clear');
    await page.fill('#site', n);
    await page.press('#site', 'Enter');
    if (await chips()) ok(await text(page, '#chips .chip bdi') === n, `${lang}: ${n} stays coded: "${await text(page, '#chips .chip bdi')}"`);
    else ok((await text(page, '#error')).includes(n), `${lang}: refuses ${n}`);
  }
  await page.fill('#site', '');
  await page.fill('#site', Array.from({ length: 60 }, (_, i) => `s${i}.com`).join(' '));
  await page.click('#addsite button');
  await page.click('#go');
  await is('#error', T.eMany, 'too many websites');

  // Servers
  await page.click('#clear');
  await page.fill('#site', 'example.com');
  await page.click('#addsite button');
  const boxes = page.locator('.srv input');
  for (let i = 0; i < await boxes.count(); i++) await boxes.nth(i).uncheck();
  await page.click('#go');
  await is('#error', T.eServers, 'check without servers');
  for (const bad of ['name.com', '999.1.1.1', 'tls://', '1.1.1.1:99999']) {
    await page.fill('#custom', bad);
    await page.click('#addserver button');
    ok((await text(page, '#error')).includes(bad), `${lang}: refuses server ${bad}`);
  }
  const before = await boxes.count();
  for (const a of ['127.0.0.1:9', 'tls://127.0.0.1:9']) {
    await page.fill('#custom', a);
    await page.press('#custom', 'Enter');
  }
  ok(await boxes.count() === before + 2, `${lang}: add servers`);
  await is('#servercount', fill(T.serverCount, { n: 2 }), 'server count');
  ok(/tls:\/\/127\.0\.0\.1:9/.test(await text(page, '.srv:last-child')) && await page.locator('.srv:last-child use[href="#i-lock"]').count() === 1, `${lang}: an encrypted server looks encrypted`);
  await page.fill('#site', 'موقع.مصر');
  await page.click('#addsite button');

  // Depth, a real check on two closed ports, and Stop
  for (const r of ['1', '4', '2']) { await page.locator(`input[name=rounds][value="${r}"]`).check(); }
  await page.locator('input[name=rounds][value="1"]').check();
  await page.click('#go');
  await page.waitForSelector('#view-result .verdict', { timeout: 60000 });
  ok(await page.locator('.verdict.green').count() === 0, `${lang}: closed ports are not "all good"`);
  await page.click('#tab-all');
  ok((await text(page, '#panel')).includes('موقع.مصر') && (await text(page, '#panel')).includes('tls://127.0.0.1:9'), `${lang}: Arabic name and encrypted server in the answers`);
  await page.locator('#panel tr', { hasText: 'موقع.مصر' }).locator('button.cell').first().click();
  ok((await text(page, '#dlgbody')).includes(domainToASCII('موقع.مصر')), `${lang}: details also give the coded name`);
  await page.keyboard.press('Escape');
  await page.click('#tab-sum');
  await page.getByRole('button', { name: T.back }).click();
  ok(await page.locator('#view-setup').isVisible(), `${lang}: back`);
  await page.click('#practice');
  await page.click('#stop');
  await page.waitForSelector('#view-setup:not([hidden])', { timeout: 10000 });
  await is('#error', '', 'stopped without an error');

  // Practice check: the planted problems, every tab, cell, download
  await practice(page);
  await is('.note', T.practiceTag, 'practice notice');
  ok(await page.locator('.verdict.red').count() === 1 && await page.locator('.probs .prob').count() === 3, `${lang}: 3 planted problems, red`);
  ok(await page.locator('.srvcard').count() === 3, `${lang}: a card per server`);
  await page.getByRole('button', { name: T.seeAll }).click();
  ok(await page.locator('#panel table.grid').isVisible(), `${lang}: every answer`);
  const cells = page.locator('button.cell');
  const states = new Set();
  for (let i = 0; i < await cells.count(); i++) {
    await cells.nth(i).click();
    const d = await text(page, '#dlgbody');
    ok(!/undefined|NaN|\{\w+\}/.test(d) && d.length > 20, `${lang}: details of answer ${i}: ${d}`);
    states.add(await text(page, '#dlgbody .pill'));
    if (i % 2) await page.keyboard.press('Escape'); else await page.click('#dlgbody button');
    ok(!await page.locator('#dlg').isVisible(), `${lang}: details close`);
  }
  ok(states.size === 3, `${lang}: answered, disputed and silent answers: ${[...states]}`);
  for (const ext of ['html', 'md', 'json']) {
    const [dl] = await Promise.all([page.waitForEvent('download'), page.click(`a[href$="report.${ext}"]`)]);
    const body = fs.readFileSync(await dl.path(), 'utf8');
    ok(body.includes('bank.example') && (ext !== 'json' || JSON.parse(body).findings.length > 0), `${lang}: report.${ext}`);
  }
  await page.click('#tab-exp');
  ok(await page.locator('.finding').count() >= 3, `${lang}: expert findings`);
  for (const s of await page.locator('#panel details > summary').all()) if (await s.isVisible()) await s.click();
  ok(await page.locator('.finding table').first().isVisible(), `${lang}: evidence opens`);
  await page.click('#tab-words');
  ok(await page.locator('.words > div').count() > 15, `${lang}: words`);
  await page.focus('#tab-words');
  await page.keyboard.press(lang === 'ar' ? 'ArrowLeft' : 'ArrowRight');
  ok(await page.locator('#tab-sum').getAttribute('aria-selected') === 'true', `${lang}: arrow keys move between tabs`);

  // Language and theme change the open result and are remembered
  const head = await text(page, '.verdict h1');
  await page.click('#lang');
  ok(await text(page, '.verdict h1') !== head, `${lang}: language changes the result`);
  await page.click('#lang');
  await page.click('#theme');
  ok(await page.evaluate(() => document.documentElement.dataset.theme) === 'dark', `${lang}: dark`);
  await page.getByRole('button', { name: T.again }).click();
  await page.waitForSelector('#view-run:not([hidden])');
  await page.waitForSelector('#view-result:not([hidden]) .verdict', { timeout: 30000 });
  await page.reload();
  await page.waitForSelector('.srv');
  ok(await page.evaluate(() => document.documentElement.dataset.theme) === 'dark', `${lang}: theme is remembered`);
  await page.click('.brand');
  await page.waitForSelector('.srv');
  await ctx.close();
}

async function layout(browser, url, lang, theme, width) {
  const { ctx, page } = await open(browser, url, lang, theme, width);
  const where = `${lang} ${theme} ${width}`;
  const look = async (view) => {
    const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    ok(wide <= 0, `${where}: ${view} is ${wide} px too wide`);
    const body = await text(page, 'body');
    ok(!/undefined|NaN|\{\w+\}|\[object/.test(body), `${where}: ${view} shows a raw value`);
    if (process.env.AXE) {
      await page.evaluate(fs.readFileSync(process.env.AXE, 'utf8'));
      const r = await page.evaluate(() => window.axe.run(document, { resultTypes: ['violations'] }));
      ok(!r.violations.length, `${where}: ${view}: ${r.violations.map((v) => v.id + ' ' + v.nodes[0].html.slice(0, 120) + ' ' + (v.nodes[0].any[0] || {}).message).join('; ')}`);
    }
    if (pictures) await page.screenshot({ path: path.join(pictures, `${lang}-${theme}-${width}-${view}.png`), fullPage: true });
  };
  await look('setup');
  await practice(page);
  await look('summary');
  for (const tab of ['all', 'exp', 'words']) { await page.click('#tab-' + tab); await look(tab); }
  await page.click('#tab-all');
  await page.locator('button.cell').nth(2).click();
  await look('details');
  await ctx.close();
}

async function programGone(browser, url, lang, gui) {
  const { ctx, page, T } = await open(browser, url, lang, 'light', 1280);
  gui.kill('SIGKILL');
  await new Promise((r) => setTimeout(r, 300));
  await page.click('#practice');
  await page.waitForFunction(() => document.getElementById('error').textContent.length > 5, null, { timeout: 15000 });
  ok((await text(page, '#error')).includes(T.lost), `${lang}: the program is closed: the page says so`);
  await ctx.close();
}
