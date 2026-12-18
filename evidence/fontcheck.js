"use strict";

/* Task 20 font probe: computed font sizes at desktop + mobile viewports,
   horizontal-overflow check, screenshots. Usage: node evidence/fontcheck.js <outdir-label>
   e.g. node evidence/fontcheck.js before  → evidence/task20-fonts-before.txt */

const { spawn } = require("child_process");
const path = require("path");
const fs = require("fs");
const { chromium } = require("playwright");

const ROOT = path.join(__dirname, "..");
const PORT = 6590;
const BASE = "http://localhost:" + PORT;
const LABEL = process.argv[2] || "after";
const OUT = path.join(__dirname, "task20-fonts-" + LABEL + ".txt");

const SELECTORS = [
    "body",
    ".brandMain",
    ".brandSub",
    "#headerRight",
    "#headerLeft label",
    "#nameInput",
    "#logout",
    "#sndToggle",
    "#connIndicator",
    ".panelHead",
    "#chatInputArea",
    "#chatInput",
    "#inputPrompt",
    "#commands",
    ".cmdHead",
    "#fxBootText"
];

const VIEWPORTS = [
    { name: "desktop", width: 1440, height: 900 },
    { name: "mobile", width: 390, height: 844 }
];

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
    const lines = [];
    const sizes = {};

    for (const vp of VIEWPORTS) {
        const page = await browser.newPage({ viewport: { width: vp.width, height: vp.height } });
        await page.goto(BASE);
        await page.waitForLoadState("domcontentloaded");

        for (const sel of SELECTORS) {
            sizes[vp.name + "|" + sel] = await page.evaluate(s => {
                const el = document.querySelector(s);
                return el ? parseFloat(getComputedStyle(el).fontSize) : null;
            }, sel);
        }

        const overflow = await page.evaluate(() => ({
            scrollW: document.documentElement.scrollWidth,
            innerW: window.innerWidth,
            bodyScrollW: document.body.scrollWidth
        }));
        lines.push(vp.name + " overflow: scrollWidth=" + overflow.scrollW +
            " bodyScrollWidth=" + overflow.bodyScrollW +
            " innerWidth=" + overflow.innerW +
            " → " + (overflow.scrollW <= overflow.innerW ? "OK" : "HORIZONTAL OVERFLOW"));

        await page.screenshot({ path: path.join(__dirname, "task20-" + vp.name + "-" + LABEL + ".png") });
        await page.close();
    }

    lines.push("");
    lines.push("element | desktop px | mobile px");
    lines.push("--------|------------|----------");
    for (const sel of SELECTORS) {
        lines.push(sel + " | " + sizes["desktop|" + sel] + " | " + sizes["mobile|" + sel]);
    }
    fs.writeFileSync(OUT, lines.join("\n") + "\n");
    console.log(lines.join("\n"));

    await browser.close();
    server.kill();
}

main().then(() => process.exit(0)).catch(e => { console.error(e); process.exit(1); });