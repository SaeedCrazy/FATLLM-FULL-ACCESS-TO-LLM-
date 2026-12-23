// Walks through the whole panel like the owner on a phone. Run by test_panel.py, which starts a hub and
// a node and passes KEY (full key), ROKEY (read-only key), DIR (a folder for files), SHOTS (optional).
const { chromium } = require("playwright");
const fs = require("fs");
const problems = [];
const bad = (m) => { problems.push(m); };
(async () => {
  const b = await chromium.launch();
  const open = async (key, scheme, width, hash = "#home") => {
    const phone = width < 600;
    const ctx = await b.newContext({ viewport: { width, height: phone ? 844 : 900 }, deviceScaleFactor: process.env.SHOTS ? 2 : 1,
      colorScheme: scheme, isMobile: phone, hasTouch: phone, locale: "fa-IR", ignoreHTTPSErrors: true, permissions: ["clipboard-read", "clipboard-write"] });
    const page = await ctx.newPage();
    page.on("console", (m) => { if (m.type() === "error" && !/Failed to load resource/.test(m.text())) bad("console: " + m.text()); });
    page.on("pageerror", (e) => bad("page error: " + e.message));
    await page.goto(key + "/panel" + hash);
    await page.waitForFunction(() => document.querySelector("#srvpick-name").textContent !== "…", null, { timeout: 15000 });
    return page;
  };
  const shot = async (page, name) => { if (process.env.SHOTS) await page.screenshot({ path: process.env.SHOTS + "/" + name + ".png" }); };
  const step = async (name, fn) => { try { await fn(); } catch (e) { bad(name + ": " + String(e.message).split("\n").slice(0, 4).join(" | ")); } };
  // every screen: nothing wider than the phone, every control named and big enough, readable text
  const audit = async (page, where) => {
    const found = await page.evaluate(() => {
      const out = [], vis = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== "hidden"; };
      if (document.documentElement.scrollWidth > innerWidth) out.push("wider than the screen: " + document.documentElement.scrollWidth);
      for (const e of document.querySelectorAll("button, input, select, textarea, [role=button]")) {
        if (!vis(e) || e.closest("[inert]") || e.closest(".skip")) continue;
        const name = e.getAttribute("aria-label") || e.innerText || (e.id && (document.querySelector(`label[for="${e.id}"]`) || {}).innerText) || e.placeholder;
        if (!name || !name.trim()) out.push("no name: " + e.outerHTML.slice(0, 90));
        const r = e.getBoundingClientRect(), box = e.type === "checkbox" ? (e.closest("label") || e).getBoundingClientRect() : r;
        if (box.height < 36 || box.width < 36) out.push("small (" + Math.round(box.width) + "x" + Math.round(box.height) + "): " + (name || "").slice(0, 30));
        if (r.left < -1 || r.right > innerWidth + 1) out.push("outside the screen: " + (name || "").slice(0, 30));
      }
      for (const e of document.querySelectorAll("body *")) {
        if (![...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim()) || !vis(e) || e.closest(".skip")) continue;
        const s = parseFloat(getComputedStyle(e).fontSize);
        if (s < 10.4) out.push("tiny text " + s + ": " + e.textContent.trim().slice(0, 30));
      }
      return [...new Set(out)];
    });
    found.forEach((f) => bad(where + ": " + f));
  };
  const text = (page, sel) => page.locator(sel).innerText();
  const tab = (page, v) => page.click(`#tabs button[data-v=${v}]`);
  const run = async (page, cmd) => {
    await page.fill("#t-cmd", cmd); await page.click("#t-run");
    await page.waitForFunction(() => !document.querySelector("#t-run").disabled, null, { timeout: 20000 });
  };
  const sheetGone = (page) => page.waitForFunction(() => !document.querySelector(".overlay"), null, { timeout: 8000 });

  const { KEY, ROKEY, DIR } = process.env;
  const flow = async (scheme) => {
    const p = await open(KEY, scheme, 390), D = DIR + "/" + scheme;
    fs.mkdirSync(D);
    fs.writeFileSync(D + "/win.txt", "one\r\ntwo\r\n"); fs.writeFileSync(D + "/latin.txt", Buffer.from([0x63, 0x61, 0x66, 0xe9, 10]));
    fs.writeFileSync(D + "/it's $(odd) name.txt", "odd"); fs.mkdirSync(D + "/full"); fs.writeFileSync(D + "/full/x", "x");

    await step("home", async () => {
      await p.waitForSelector("#minis .mini"); await p.waitForTimeout(1000);
      if (!/همه‌چیز آماده است|آفلاین/.test(await text(p, "#hero-title"))) bad("hero: " + await text(p, "#hero-title"));
      if (await p.locator("#srv-grid .srv").count() < 4) bad("server cards are missing");
      if (!/نسخه‌ی قدیمی/.test(await text(p, "#srv-grid"))) bad("an old version is not marked");
      await audit(p, "home"); await shot(p, scheme + "-home");
      await p.screenshot({ path: "/dev/null", type: "png", fullPage: true }).catch(() => {});
    });
    await step("server sheet and check-up", async () => {
      await p.locator("#srv-grid .srv", { hasText: "iran" }).first().click();
      await p.waitForSelector(".sheet"); await audit(p, "server sheet"); await shot(p, scheme + "-server");
      await p.locator(".sheet .btn", { hasText: "بررسی سلامت" }).click();
      await p.waitForSelector(".sheet .check", { timeout: 60000 });
      const t = await text(p, ".sheet"); if (!/راه اتصال/.test(t) || !/گیگ خالی|مگابایت خالی/.test(t)) bad("node check-up says: " + t);
      await p.goBack(); await sheetGone(p);                       // the phone's back button closes a sheet
      if (await p.locator("#v-home").isHidden()) bad("back left the page instead of closing the sheet");
    });
    await step("terminal", async () => {
      await tab(p, "term");
      await run(p, "echo hello; printf 'a\\rb\\rdone\\n'; exit 3");
      let t = await text(p, "#t-out");
      if (!/hello/.test(t) || !/✗ exit 3/.test(t) || !/\ndone\n/.test("\n" + t + "\n")) bad("terminal shows: " + t);
      await run(p, "cd " + D); await run(p, "pwd; ls");
      t = await text(p, "#t-out"); if (!t.includes(D + "\n") || !/win\.txt/.test(t)) bad("cd is not remembered: " + t.slice(-300));
      if (!(await text(p, "#t-on")).includes(D)) bad("the folder is not shown");
      await run(p, "cd"); await run(p, "seq 1 300");
      await p.check("#t-all"); await run(p, "echo here is $((6*7))");
      t = await text(p, "#t-out"); if ((t.match(/here is 42/g) || []).length < 3) bad("not every server answered: " + t.slice(-400));
      await p.uncheck("#t-all"); await audit(p, "terminal"); await shot(p, scheme + "-terminal");
      await p.fill("#t-cmd", ""); await p.press("#t-cmd", "ArrowUp");
      if (!/here is/.test(await p.inputValue("#t-cmd"))) bad("arrow up does not bring the last command");
      await p.fill("#t-cmd", "echo begun; sleep 60"); await p.click("#t-run"); await p.waitForSelector("#t-stop:not([hidden])");
      await p.waitForTimeout(2500); await p.click("#t-stop");
      await p.waitForFunction(() => /\(stopped\)/.test(document.querySelector("#t-out").innerText), null, { timeout: 15000 });
    });
    await step("a page closed while a command runs", async () => {
      await p.fill("#t-cmd", "echo first; sleep 4; echo second; exit 5"); await p.click("#t-run"); await p.waitForTimeout(700);
      await p.reload(); await p.waitForFunction(() => /second[\s\S]*✗ exit 5/.test(document.querySelector("#t-out").innerText), null, { timeout: 20000 });
      const t = await text(p, "#t-out"); if ((t.match(/^first$/gm) || []).length !== 1) bad("resumed output: " + t);
    });
    await step("files", async () => {
      await tab(p, "files"); await p.fill("#f-path", D); await p.click("#f-go");
      const row = (n) => p.locator("#f-list .item", { hasText: n });
      await row("win.txt").waitFor(); await audit(p, "files"); await shot(p, scheme + "-files");
      await row("win.txt").click(); await p.locator(".sheet .btn", { hasText: "ویرایش" }).click();
      await p.fill(".sheet textarea", "one\ntwo\nthree\n"); await audit(p, "editor");
      await p.mouse.click(195, 8);                                 // a tap outside must not lose the text
      await p.locator(".sheet", { hasText: "ذخیره نشده" }).locator(".btn", { hasText: "انصراف" }).click();
      await p.locator(".sheet .btn", { hasText: "ذخیره" }).click(); await sheetGone(p);
      if (fs.readFileSync(D + "/win.txt", "latin1") !== "one\r\ntwo\r\nthree\r\n") bad("line ends were changed: " + JSON.stringify(fs.readFileSync(D + "/win.txt", "latin1")));
      await row("latin.txt").click(); await p.waitForSelector(".sheet .note.warn");
      if (await p.locator(".sheet .btn", { hasText: "ویرایش" }).count()) bad("a file that is not UTF-8 can be edited");
      await p.keyboard.press("Escape"); await sheetGone(p);
      await row("odd").locator(".more").click(); await audit(p, "file menu"); await shot(p, scheme + "-filemenu");
      await p.locator(".menu .btn", { hasText: "تغییر اسم" }).click(); await p.fill("#fn-name", "win.txt"); await p.locator(".sheet .btn.pri").click();
      await p.waitForFunction(() => /هست/.test((document.querySelector(".sheet .err") || {}).textContent || ""));
      await p.fill("#fn-name", "-new 'name'.txt"); await p.locator(".sheet .btn.pri").click(); await sheetGone(p);
      await row("-new 'name'.txt").waitFor(); if (!fs.existsSync(D + "/-new 'name'.txt")) bad("rename did not happen");
      for (const n of ["-new 'name'.txt", "full"]) {
        await row(n).locator(".more").click(); await p.locator(".menu .btn", { hasText: "حذف" }).click();
        await p.locator(".sheet .btn.danger").click(); await row(n).waitFor({ state: "detached" });
      }
      if (fs.existsSync(D + "/full")) bad("delete did not happen");
      await p.click("#f-new"); await p.fill("#fn-name", "made here"); await p.locator(".sheet .btn", { hasText: "پوشه" }).click(); await sheetGone(p); await row("made here").waitFor();
      await p.click("#f-new"); await p.fill("#fn-name", "note.txt"); await p.locator(".sheet .btn", { hasText: "فایل متنی" }).click();
      await p.fill(".sheet textarea", "سلام"); await p.locator(".sheet .btn", { hasText: "ذخیره" }).click(); await sheetGone(p);
      if (fs.readFileSync(D + "/note.txt", "utf8") !== "سلام") bad("new file: " + fs.readFileSync(D + "/note.txt", "utf8"));
      const big = Buffer.alloc(9 << 20, 7);
      await p.setInputFiles("#f-file", [{ name: "up.bin", mimeType: "application/octet-stream", buffer: big }, { name: "note.txt", mimeType: "text/plain", buffer: Buffer.from("replaced") }]);
      await p.locator(".sheet .btn.pri", { hasText: "جایگزین" }).click(); await row("up.bin").waitFor({ timeout: 20000 });
      await p.waitForFunction(() => document.querySelector("#f-prog").hidden);
      if (!fs.readFileSync(D + "/up.bin").equals(big) || fs.readFileSync(D + "/note.txt", "utf8") !== "replaced") bad("upload differs");
      await p.fill("#f-path", "/"); await p.click("#f-go"); await row("etc").first().waitFor(); await p.locator("#f-list .item[aria-label='پوشه etc'] .more").click();
      if (await p.locator(".menu .btn.danger").count()) bad("/etc can be deleted with a button");
      await p.keyboard.press("Escape"); await sheetGone(p);
    });
    await step("activity", async () => {
      await tab(p, "activity"); await p.waitForSelector("#a-list .item"); await p.waitForTimeout(400);
      if (/در جریان/.test(await text(p, "#a-list"))) bad("something finished is shown as running");
      await audit(p, "activity"); await shot(p, scheme + "-activity");
      await p.selectOption("#a-server", "iran"); await p.waitForTimeout(500);
    });
    await step("settings and keys", async () => {
      await tab(p, "settings"); await p.waitForSelector("#k-list .item"); await audit(p, "settings"); await shot(p, scheme + "-settings");
      await p.click("#s-msg-copy"); const clip = await p.evaluate(() => navigator.clipboard.readText());
      if (clip !== "FATLLM key: " + KEY) bad("copied message: " + clip.slice(0, 40));
      await p.click("#k-add"); await audit(p, "new key"); await p.fill("#nk-name", "gpt-" + scheme); await p.locator(".sheet .seg button", { hasText: "۷ روز" }).click();
      await p.locator(".sheet .btn.pri").click(); await p.waitForSelector(".sheet .keybox"); await p.locator(".sheet .btn.pri").click(); await sheetGone(p);
      const item = p.locator("#k-list .item", { hasText: "gpt-" + scheme }); await item.waitFor(); if (!/روز دیگر/.test(await item.innerText())) bad("the new key has no end: " + await item.innerText());
      await item.click(); await p.locator(".sheet .btn", { hasText: "حذف" }).click(); await p.locator(".sheet .btn.danger", { hasText: "حذف" }).click(); await item.waitFor({ state: "detached" });
      await p.click("#s-doctor"); await p.waitForSelector(".sheet .check", { timeout: 60000 }); await audit(p, "check-up"); await shot(p, scheme + "-doctor");
      const en = await p.locator(".sheet .check span.ltr").allInnerTexts(); if (en.length) bad("check-up lines without Persian: " + en.join(" / "));
      await p.keyboard.press("Escape"); await sheetGone(p);
    });
    await step("add a server", async () => {
      await tab(p, "home"); await p.locator(".srv.add").click(); await p.fill("#as-name", "bad name"); await p.locator(".sheet .btn.pri").click();
      if (!(await text(p, ".sheet .err")).trim()) bad("a wrong name is accepted");
      await p.fill("#as-name", "de-" + scheme); await p.locator(".sheet .seg button", { hasText: "۷ روز" }).click(); await p.locator(".sheet .btn.pri").click();
      await p.waitForSelector(".sheet .keybox code"); if (!/join_/.test(await text(p, ".sheet .keybox code"))) bad("no join line");
      await audit(p, "join line"); await shot(p, scheme + "-join"); await p.keyboard.press("Escape"); await sheetGone(p);
      await p.locator("#srv-grid .srv", { hasText: "de-" + scheme }).click(); if (!/روز دیگر/.test(await text(p, ".sheet"))) bad("the join line's end is not shown");
      await p.locator(".sheet .btn.danger").click(); await p.locator(".sheet .btn.danger").click(); await sheetGone(p);
    });
    await step("update everything", async () => {
      await tab(p, "settings"); await p.click("#s-update"); await p.locator(".sheet .btn.pri").click();
      await p.waitForFunction(() => /تمام شد/.test((document.querySelector(".sheet") || {}).innerText), null, { timeout: 30000 });
      if (!/pretend update/.test(await text(p, ".sheet pre"))) bad("the update's own words are missing");
      await audit(p, "update"); await p.keyboard.press("Escape"); await sheetGone(p);
    });
    await step("back goes to the tab before", async () => {
      await tab(p, "home"); await tab(p, "files"); await p.goBack(); await p.waitForTimeout(200);
      if (await p.locator("#v-home").isHidden()) bad("back does not return to the tab before");
    });
    await p.context().close();
  };
  const readOnly = async () => {
    const p = await open(ROKEY, "dark", 390); await p.waitForTimeout(800);
    await step("read-only key", async () => {
      if (await p.locator("#tabs button[data-v=term]").isVisible() || await p.locator("#hero-add").isVisible()) bad("a read-only panel offers what it cannot do");
      await audit(p, "read-only home"); await shot(p, "ro-home");
      await tab(p, "files"); await p.fill("#f-path", DIR); await p.click("#f-go"); await p.waitForSelector("#f-list .item");
      if (await p.locator("#f-upload").isVisible()) bad("read-only upload");
      await tab(p, "settings"); await p.waitForTimeout(400); if (await p.locator("#k-list").isVisible() || await p.locator("#s-off").isVisible()) bad("read-only settings");
      await audit(p, "read-only settings"); await shot(p, "ro-settings");
    });
    await p.context().close();
  };
  const desktop = async () => {
    const p = await open(KEY, "dark", 1280); await p.waitForTimeout(1200);
    for (const v of ["home", "term", "files", "activity", "settings"]) { await tab(p, v); await p.waitForTimeout(500); await audit(p, "desktop " + v); await shot(p, "desk-" + v); }
    await p.context().close();
  };
  // the right server, whatever happens in between (answers of the hub are changed on the way here)
  const mixups = async () => {
    const p = await open(KEY, "light", 390), D = DIR + "/mix", sent = [];
    fs.mkdirSync(D); fs.writeFileSync(D + "/a.conf", "one\n");
    let hide = "", offline = "", block = false;
    const onOf = (u) => new URL(u).searchParams.get("on") || "main";
    await p.route(/\/servers\?/, async (r) => {
      if (block) return r.abort();
      const res = await r.fetch(), d = await res.json();
      d.servers = d.servers.filter((s) => s.name !== hide).map((s) => s.name === offline || (offline && s.name === "old-one") ? Object.assign(s, { online: false }) : s);
      await r.fulfill({ response: res, json: d });
    });
    const again = () => p.evaluate(() => loadServers());
    await step("restart one server only", async () => {
      await p.route(/\/run(\?|$)/, (r) => { sent.push(onOf(r.request().url()) + " " + JSON.parse(r.request().postData()).cmd);
        r.fulfill({ json: { job: "aabbccdd", done: true, exit_code: 0, output: "", next_offset: 0, seconds: 0 } }); });
      await p.evaluate(() => selectServer("iran")); await tab(p, "term"); await p.check("#t-all");
      if (!/همه/.test(await text(p, "#t-on"))) bad("the prompt does not say that it is for every server");
      await tab(p, "home"); await p.locator("#actions .danger").click(); await p.locator(".sheet .btn.danger").click(); await p.waitForTimeout(500);
      if (sent.join("|") !== "iran systemctl reboot") bad("restart went to: " + sent.join("|"));
      sent.length = 0; offline = "iran"; await again();              // the others are gone: the hidden tick must not count
      await p.fill("#t-cmd", "touch x"); await p.click("#t-run"); await p.waitForTimeout(400);
      if (sent.join("|") !== "iran touch x") bad("typed at iran, went to: " + sent.join("|"));
      sent.length = 0; offline = ""; hide = "iran"; await p.fill("#t-cmd", "touch y"); await again();
      await p.click("#t-run"); await p.locator(".sheet .btn", { hasText: "انصراف" }).click(); await p.waitForTimeout(200);
      if (sent.length) bad("ran on another server without asking: " + sent.join("|"));
      hide = ""; await again(); await p.fill("#t-cmd", ""); await p.unroute(/\/run(\?|$)/);
    });
    await step("a file stays with its server", async () => {
      await p.evaluate(() => selectServer("iran")); await tab(p, "files"); await p.fill("#f-path", D); await p.click("#f-go");
      await p.route(/\/file\?/, async (r) => {
        if (r.request().method() !== "PUT") return r.continue();
        sent.push(onOf(r.request().url())); await new Promise((ok) => setTimeout(ok, 400)); r.continue();
      });
      const row = (n) => p.locator("#f-list .item", { hasText: n });
      await row("a.conf").waitFor(); sent.length = 0;
      await p.setInputFiles("#f-file", ["1", "2", "3"].map((n) => ({ name: n + ".txt", mimeType: "text/plain", buffer: Buffer.from(n) })));
      await p.waitForTimeout(150); await p.evaluate(() => selectServer("main"));
      await p.waitForFunction(() => document.querySelector("#f-prog").hidden, null, { timeout: 10000 });
      if (sent.join() !== "iran,iran,iran") bad("one upload went to: " + sent.join());
      await p.evaluate(() => selectServer("iran")); await p.waitForTimeout(400); await p.fill("#f-path", D); await p.click("#f-go"); await row("a.conf").click();
      await p.locator(".sheet .btn", { hasText: "ویرایش" }).click(); await p.fill(".sheet textarea", "two\n");
      sent.length = 0; hide = "iran"; await again(); await p.locator(".sheet .btn", { hasText: "ذخیره" }).click(); await p.waitForTimeout(900);
      if (sent.join() !== "iran") bad("the edit went to: " + sent.join());
      hide = ""; await again();
    });
    await step("numbers of the chosen server", async () => {
      await p.route(/\/stats\?on=iran/, async (r) => { const res = await r.fetch(), d = await res.json(); d.hostname = "iranhost"; await new Promise((ok) => setTimeout(ok, 900)); await r.fulfill({ response: res, json: d }); });
      await tab(p, "home"); await p.evaluate(() => selectServer("iran")); await p.waitForTimeout(150); await p.evaluate(() => selectServer("main")); await p.waitForTimeout(1500);
      if (/iranhost/.test(await text(p, "#minis"))) bad("another server's numbers under the name " + await text(p, "#h-name"));
    });
    await step("a command outlives a restart of its server's agent", async () => {
      let first = true;
      await p.route(/\/job\//, (r) => {
        if (!first) return r.continue();
        first = false;
        r.fulfill({ status: 503, json: { error: "server main restarted its agent; ask for job x again" } });
      });
      await tab(p, "term"); await p.fill("#t-cmd", "echo begin; sleep 3; echo finished; exit 7"); await p.click("#t-run");
      await p.waitForFunction(() => /finished[\s\S]*✗ exit 7/.test(document.querySelector("#t-out").innerText), null, { timeout: 15000 });
      if (first) bad("the panel never asked for the job");
      await p.unroute(/\/job\//);
    });
    await step("a command outlives a long cut", async () => {
      await tab(p, "term"); await p.fill("#t-cmd", "echo begin; sleep 2; echo end; exit 4"); await p.click("#t-run"); await p.waitForTimeout(500);
      await p.evaluate(() => { const real = window.setTimeout; window.setTimeout = (f, ms, ...a) => real(f, Math.min(ms, 40), ...a); });   // hurry
      await p.route(/\/job\//, (r) => r.abort());
      await p.locator("#t-out .btn", { hasText: "دوباره بپرس" }).waitFor({ timeout: 15000 });
      block = true; await p.reload(); await p.waitForTimeout(700);               // still cut off when the page opens again
      await p.unroute(/\/job\//); block = false; await again();
      await p.waitForFunction(() => /end[\s\S]*✗ exit 4/.test(document.querySelector("#t-out").innerText), null, { timeout: 10000 });
    });
    await p.context().close();
  };
  const wrong = async () => {
    const ctx = await b.newContext({ ignoreHTTPSErrors: true }), p = await ctx.newPage(), r = await p.goto(KEY.slice(0, -4) + "zzzz/panel");
    if (r.status() !== 404) bad("a wrong key opens a page"); await ctx.close();
  };
  await Promise.all([flow("dark"), flow("light"), readOnly(), desktop(), wrong(), mixups()]);
  await b.close();
  console.log(problems.length ? problems.join("\n") : "no problems");
  process.exit(problems.length ? 1 : 0);
})().catch((e) => { console.log("crashed: " + e.stack); process.exit(1); });
