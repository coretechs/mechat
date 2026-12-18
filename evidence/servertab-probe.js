"use strict";

/* Task 24 probe: server tab text vs panel inner edge, both viewports. */

const { spawn } = require("child_process");
const path = require("path");
const { chromium } = require("playwright");

const ROOT = path.join(__dirname, "..");
const PORT = 6596;
const BASE = "http://localhost:" + PORT;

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
        const t = setTimeout(() => rej(new Error("start timeout: " + srvOut)), 10000);
        const iv = setInterval(() => { if(srvOut.includes("Express server started")) { clearTimeout(t); clearInterval(iv); res(); } }, 50);
    });

    const browser = await chromium.launch();
    let fails = 0;
    for(const vp of [{ name: "desktop", width: 1440, height: 900 }, { name: "mobile", width: 390, height: 844 }]) {
        const page = await browser.newPage({ viewport: { width: vp.width, height: vp.height } });
        await page.goto(BASE);
        await page.waitForLoadState("domcontentloaded");
        const m = await page.evaluate(() => {
            const panel = document.getElementById("chatText");
            const tab = document.getElementById("serverTab");
            const tabs = document.getElementById("tabs");
            /* the text's real box, not the element box (padding is inside it) */
            const range = document.createRange();
            range.selectNodeContents(tab);
            const tr = range.getBoundingClientRect();
            const pr = panel.getBoundingClientRect();
            const tar = tabs.getBoundingClientRect();
            return {
                gap: +(tr.left - pr.left - 1).toFixed(1), /* panel border is 1px */
                tabsScroll: tabs.scrollWidth <= tabs.clientWidth + 1
            };
        });
        const ok = m.gap >= 6 && m.tabsScroll;
        if(!ok) fails++;
        console.log((ok ? "PASS" : "FAIL") + " — " + vp.name + ": server tab gap=" + m.gap + "px (want >=6), tabs fit=" + m.tabsScroll);
        await page.close();
    }
    await browser.close();
    server.kill();
    console.log("\n" + (fails ? fails + " failed" : "2/2 passed"));
    process.exit(fails ? 1 : 0);
}

main().catch(e => { console.error(e); process.exit(1); });