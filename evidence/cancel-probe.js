"use strict";

/* task 22 debug probe: sender-cancel F-6 scenario with step-by-step state */

const { spawn } = require("child_process");
const path = require("path");
const { chromium } = require("playwright");

const ROOT = path.join(__dirname, "..");
const PORT = 6595;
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
    const alice = await browser.newPage();
    const bob = await browser.newPage();
    alice.on("pageerror", e => console.log("PAGEERR alice:", String(e).split("\n")[0]));
    bob.on("pageerror", e => console.log("PAGEERR bob:", String(e).split("\n")[0]));

    await Promise.all([alice.goto(BASE), bob.goto(BASE)]);
    await alice.fill("#nameInput", "cx-alice");
    await alice.press("#nameInput", "Enter");
    await alice.waitForFunction(() => APP.name === "cx-alice" && APP.pubKey, null, { timeout: 5000 });
    await bob.fill("#nameInput", "cx-bob");
    await bob.press("#nameInput", "Enter");
    await bob.waitForFunction(() => APP.name === "cx-bob" && APP.pubKey, null, { timeout: 5000 });
    await alice.waitForFunction(() => APP.users.some(u => u.name === "cx-bob" && APP.secrets[u.name]), null, { timeout: 5000 });

    const content = require("node:crypto").randomBytes(20 * 1024 * 1024);
    const t0 = Date.now();
    await alice.evaluate(b64 => {
        const bin = atob(b64), bytes = new Uint8Array(bin.length);
        for(let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        filesSend("cx-bob", new File([bytes], "cancel-me.bin"));
    }, content.toString("base64"));
    console.log("sent at +" + (Date.now() - t0) + "ms");

    /* poll alice tx state for 3s */
    for(let i = 0; i < 10; i++) {
        await new Promise(r => setTimeout(r, 300));
        const st = await alice.evaluate(() => {
            const out = Object.keys(FILES.tx).map(k => ({
                name: FILES.tx[k].name, seq: FILES.tx[k].seq, inflight: FILES.tx[k].inflight, done: FILES.tx[k].done
            }));
            const inds = [...document.querySelectorAll(".fileIndTx")].map(e => ({ cls: e.className, onclick: !!e.onclick, text: e.textContent }));
            return JSON.stringify({ tx: out, inds: inds });
        });
        console.log("+" + (Date.now() - t0) + "ms alice: " + st);
        if(i === 3) {
            const clicked = await alice.evaluate(() => {
                const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "cx-bob");
                const ind = row && row.parentNode.querySelector(".fileIndTx");
                if(!ind) return "no indicator found";
                ind.click();
                return "clicked (" + ind.className + ")";
            });
            console.log("click result: " + clicked);
        }
    }

    const after = await Promise.all([alice, bob].map((p, i) => p.evaluate(side => JSON.stringify({
        tx: Object.keys(FILES.tx), rx: Object.keys(FILES.rx).map(k => FILES.rx[k].name)
    }), i ? "bob" : "alice")));
    console.log("final alice: " + after[0]);
    console.log("final bob:   " + after[1]);

    await browser.close();
    server.kill();
}

main().catch(e => { console.error(e); process.exit(1); });