"use strict";
/* sound probe (task 19 follow-up): is fxBlip reached, is ctx running,
   does the silent catch swallow anything? */
const { spawn } = require("child_process");
const { chromium } = require("playwright");
const ROOT = "/home/daniel/Source/mechat";
const PORT = 6581;
const BASE = "http://localhost:" + PORT;

async function run (label, launchArgs) {
    const server = spawn(process.execPath, ["app/server.js"], {
        cwd: ROOT,
        env: { ...process.env, NODE_CONFIG: JSON.stringify({ env: "test", port: PORT }) },
        stdio: ["ignore", "pipe", "pipe"]
    });
    let out = "";
    server.stdout.on("data", d => out += d);
    server.stderr.on("data", d => out += d);
    await new Promise((res, rej) => {
        const t = setTimeout(() => rej(new Error(out)), 10000);
        const iv = setInterval(() => { if(out.includes("started")) { clearTimeout(t); clearInterval(iv); res(); } }, 50);
    });

    const browser = await chromium.launch({ args: launchArgs });
    const alice = await browser.newPage();
    const bob = await browser.newPage();
    const errs = [];
    alice.on("pageerror", e => errs.push("alice: " + e));
    bob.on("pageerror", e => errs.push("bob: " + e));

    /* instrument BEFORE any gesture: wrap fxBlip to log calls + errors */
    for(const page of [alice, bob]) {
        await page.addInitScript(() => {
            window.__blips = [];
            window.__blipErrs = [];
            Object.defineProperty(window, "__spyReady", { value: true });
            document.addEventListener("DOMContentLoaded", () => {
                /* fx.js defines fxBlip as a global function decl — wrap it */
                const orig = window.fxBlip;
                window.fxBlip = function (freq, dur, gain, delay) {
                    window.__blips.push({ freq, dur, gain, delay: delay || 0, state: window.FX && window.FX.ctx ? window.FX.ctx.state : "noctx", on: window.FX && window.FX.on });
                    try { return orig.apply(this, arguments); }
                    catch(e) { window.__blipErrs.push(String(e)); }
                };
            });
        });
    }

    await alice.goto(BASE);
    await alice.keyboard.press("Enter"); /* boot skip = first gesture */
    await alice.fill("#nameInput", "snd-alice");
    await alice.press("#nameInput", "Enter");
    await alice.waitForFunction(() => APP.name === "snd-alice", null, { timeout: 8000 });

    await bob.goto(BASE);
    await bob.keyboard.press("Enter");
    await bob.fill("#nameInput", "snd-bob");
    await bob.press("#nameInput", "Enter");
    await bob.waitForFunction(() => APP.name === "snd-bob", null, { timeout: 8000 });
    await alice.waitForFunction(() => APP.secrets["snd-bob"], null, { timeout: 5000 });

    await alice.fill("#chatInput", "/msg snd-bob hello-sound");
    await alice.press("#chatInput", "Enter");
    await bob.waitForFunction(() => document.getElementById("messages").textContent.includes("hello-sound") || APP.messages["snd-alice"], null, { timeout: 5000 });
    await new Promise(r => setTimeout(r, 500));

    const report = {};
    for(const [who, page] of [["alice", alice], ["bob", bob]]) {
        report[who] = await page.evaluate(() => JSON.stringify({
            unlocked: FX.unlocked,
            on: FX.on,
            ctxExists: !!FX.ctx,
            ctxState: FX.ctx ? FX.ctx.state : null,
            sampleRate: FX.ctx ? FX.ctx.sampleRate : null,
            blips: window.__blips,
            blipErrs: window.__blipErrs
        }));
    }
    console.log("=== " + label + " ===");
    for(const who of ["alice", "bob"]) {
        const r = JSON.parse(report[who]);
        console.log(who + ": unlocked=" + r.unlocked + " on=" + r.on + " ctx=" + (r.ctxExists ? r.ctxState + "@" + r.sampleRate : "NULL") + " blipErrs=" + JSON.stringify(r.blipErrs));
        console.log("   blips(" + r.blips.length + "): " + JSON.stringify(r.blips.map(b => b.freq + "Hz@" + b.state + (b.on ? "" : "/OFF"))));
    }
    console.log("pageerrors: " + JSON.stringify(errs));

    await browser.close();
    server.kill("SIGTERM");
}

async function main () {
    await run("default autoplay policy", []);
    await run("no-user-gesture-required", ["--autoplay-policy=no-user-gesture-required"]);
}
main().catch(e => { console.error(e); process.exit(1); });