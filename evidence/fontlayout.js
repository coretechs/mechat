"use strict";

/* Task 20 mobile layout probe: geometry + clipping checks at 390x844 and
   1440x900. Bigger fonts risk: panelHead nowrap clipping, collapsed chat
   input, header overflow, panels eating the viewport. */

const { spawn } = require("child_process");
const path = require("path");
const { chromium } = require("playwright");

const ROOT = path.join(__dirname, "..");
const PORT = 6591;
const BASE = "http://localhost:" + PORT;

const CHECKS = [];
const check = (name, ok, detail) => CHECKS.push((ok ? "PASS" : "FAIL") + " — " + name + (detail ? " (" + detail + ")" : ""));

async function probeViewport (browser, vpName, width, height) {
    const page = await browser.newPage({ viewport: { width, height } });
    const errors = [];
    page.on("pageerror", e => errors.push(String(e)));
    await page.goto(BASE);
    await page.waitForLoadState("domcontentloaded");

    const geo = await page.evaluate(() => {
        const box = sel => {
            const el = document.querySelector(sel);
            if (!el) return null;
            const r = el.getBoundingClientRect();
            return { x: +r.x.toFixed(1), y: +r.y.toFixed(1), w: +r.width.toFixed(1), h: +r.height.toFixed(1) };
        };
        const clipped = sel => {
            const el = document.querySelector(sel);
            return el ? { scrollW: el.scrollWidth, clientW: el.clientWidth, clipped: el.scrollWidth > el.clientWidth + 1 } : null;
        };
        return {
            header: box("#header"),
            headerLeft: box("#headerLeft"),
            headerRight: box("#headerRight"),
            chatArea: box("#chatArea"),
            chatText: box("#chatText"),
            chatList: box("#chatList"),
            chatInputArea: box("#chatInputArea"),
            chatInput: box("#chatInput"),
            tabs: box("#tabs"),
            feedHead: clipped("#chatText .panelHead"),
            registryHead: clipped("#URTitle"),
            commands: box("#commands"),
            scrollW: document.documentElement.scrollWidth
        };
    });

    const tag = vpName;
    check(tag + ": no horizontal page overflow", geo.scrollW <= width, "scrollWidth=" + geo.scrollW);
    for (const part of ["headerLeft", "headerRight", "chatText", "chatList", "chatInputArea", "chatInput", "commands"]) {
        check(tag + ": " + part + " inside viewport", geo[part] && geo[part].x >= 0 && geo[part].x + geo[part].w <= width + 1,
            geo[part] ? "x=" + geo[part].x + " w=" + geo[part].w : "missing");
    }
    check(tag + ": feed panelHead not clipped", geo.feedHead && !geo.feedHead.clipped, JSON.stringify(geo.feedHead));
    check(tag + ": registry panelHead not clipped", geo.registryHead && !geo.registryHead.clipped, JSON.stringify(geo.registryHead));
    check(tag + ": chat input usable when visible (h=0 only if pre-login hidden)",
        (geo.chatInputArea && geo.chatInputArea.w === 0) ||
        (geo.chatInput && geo.chatInput.h >= 20 && geo.chatInput.w >= width * 0.6),
        "h=" + (geo.chatInput && geo.chatInput.h) + " w=" + (geo.chatInput && geo.chatInput.w));
    check(tag + ": chat input row height sane (<= 80px)", geo.chatInputArea && geo.chatInputArea.h <= 80, "h=" + (geo.chatInputArea && geo.chatInputArea.h));

    /* interactive: type into chat input via the real name flow, tab bar renders */
    await page.fill("#nameInput", "fontprobe");
    await page.press("#nameInput", "Enter");
    await page.waitForFunction(() => APP.name === "fontprobe" && APP.pubKey && APP.pubKey.length === 32, null, { timeout: 5000 });
    check(tag + ": name set (login path works at new font size)", true);

    const after = await page.evaluate(() => {
        const el = document.querySelector("#chatInput");
        const r = el.getBoundingClientRect();
        const cs = getComputedStyle(el);
        return { h: +r.height.toFixed(1), w: +r.width.toFixed(1), fontPx: parseFloat(cs.fontSize), scrollW: document.documentElement.scrollWidth };
    });
    check(tag + ": post-login chatInput visible & roomy (h >= fontPx)", after.h >= after.fontPx,
        "h=" + after.h + " font=" + after.fontPx);
    check(tag + ": post-login no horizontal overflow", after.scrollW <= width, "scrollWidth=" + after.scrollW);
    check(tag + ": no uncaught page errors", errors.length === 0, errors.join("; "));

    await page.close();
}

async function main () {
    const server = spawn(process.execPath, ["app/server.js"], {
        cwd: ROOT,
        env: { ...process.env, NODE_CONFIG: JSON.stringify({ env: "test", port: PORT }) },
        stdio: ["ignore", "pipe", "pipe"]
    });
    let srvOut = "";
    server.stdout.on("data", d => srvOut += d);
    server.stderr.on("data", d => srvOut += d);
    await new Promise((res, rej) => {
        const t = setTimeout(() => rej(new Error("server start timeout: " + srvOut)), 10000);
        const iv = setInterval(() => { if (srvOut.includes("Express server started")) { clearTimeout(t); clearInterval(iv); res(); } }, 50);
    });

    const browser = await chromium.launch();
    await probeViewport(browser, "desktop", 1440, 900);
    await probeViewport(browser, "mobile", 390, 844);
    await browser.close();
    server.kill();

    console.log(CHECKS.join("\n"));
    const fails = CHECKS.filter(c => c.startsWith("FAIL")).length;
    console.log("\n" + (CHECKS.length - fails) + "/" + CHECKS.length + " layout checks passed");
    process.exit(fails ? 1 : 0);
}

main().catch(e => { console.error(e); process.exit(1); });