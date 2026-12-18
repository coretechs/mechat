"use strict";

/* Task 21 mobile probe: two pages at 390x844, real file transfer,
   overflow + indicator checks on both sides. */

const { spawn } = require("child_process");
const path = require("path");
const { chromium } = require("playwright");

const ROOT = path.join(__dirname, "..");
const PORT = 6594;
const BASE = "http://localhost:" + PORT;

const results = [];
const check = (name, ok, detail) => { results.push({ name, ok }); console.log((ok ? "PASS" : "FAIL") + " — " + name + (detail ? " (" + detail + ")" : "")); };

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
    const vp = { width: 390, height: 844 };
    const errors = [];

    const alice = await browser.newPage({ viewport: vp });
    const bob = await browser.newPage({ viewport: vp });
    alice.on("pageerror", e => errors.push("alice: " + e));
    bob.on("pageerror", e => errors.push("bob: " + e));

    await Promise.all([alice.goto(BASE), bob.goto(BASE)]);
    await alice.fill("#nameInput", "mob-alice");
    await alice.press("#nameInput", "Enter");
    await alice.waitForFunction(() => APP.name === "mob-alice" && APP.pubKey && APP.pubKey.length === 32, null, { timeout: 5000 });
    await bob.fill("#nameInput", "mob-bob");
    await bob.press("#nameInput", "Enter");
    await bob.waitForFunction(() => APP.name === "mob-bob" && APP.pubKey && APP.pubKey.length === 32, null, { timeout: 5000 });
    await alice.waitForFunction(() => APP.users.some(u => u.name === "mob-bob" && APP.secrets[u.name]), null, { timeout: 5000 });

    /* 200KB transfer, mobile viewports both sides */
    const content = require("node:crypto").randomBytes(200 * 1024);
    await alice.evaluate(b64 => {
        const bin = atob(b64), bytes = new Uint8Array(bin.length);
        for(let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        filesSend("mob-bob", new File([bytes], "mobile probe.bin"));
    }, content.toString("base64"));

    const ready = await (async () => { try {
        await bob.waitForFunction(() => {
            const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "mob-alice");
            const ind = row && row.parentNode.querySelector(".fileIndReady");
            return ind && ind.title.includes("mobile probe");
        }, null, { timeout: 20000 });
        return true;
    } catch { return false; } })();
    check("mobile: 200KB transfer completes, ready indicator on bob's row", ready);

    const geo = await Promise.all([alice, bob].map(p => p.evaluate(() => ({
        scrollW: document.documentElement.scrollWidth,
        innerW: window.innerWidth,
        icon: !!document.querySelector('span[data-name] .fileSend'),
        ind: [...document.querySelectorAll(".fileIndRx, .fileIndTx")].map(e => ({ text: e.textContent, w: e.getBoundingClientRect().width }))
    }))));

    check("mobile: alice no horizontal overflow", geo[0].scrollW <= geo[0].innerW, "scrollW=" + geo[0].scrollW);
    check("mobile: bob no horizontal overflow", geo[1].scrollW <= geo[1].innerW, "scrollW=" + geo[1].scrollW);
    check("mobile: send icon visible on rows", geo[0].icon && geo[1].icon);
    check("mobile: indicators render inside the row width",
        geo[1].ind.length > 0 && geo[1].ind.every(i => i.w > 0 && i.w <= 390),
        JSON.stringify(geo[1].ind));

    await alice.screenshot({ path: path.join(__dirname, "task21-mobile-alice.png") });
    await bob.screenshot({ path: path.join(__dirname, "task21-mobile-bob.png") });

    await browser.close();
    server.kill();
    const fails = results.filter(r => !r.ok).length;
    console.log("\n" + (results.length - fails) + "/" + results.length + " mobile file-transfer checks passed");
    process.exit(fails ? 1 : 0);
}

main().catch(e => { console.error(e); process.exit(1); });