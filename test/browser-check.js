"use strict";

/* Browser check: real chromium against the real server — connect, set name,
   set pubkey, send a DM between two pages, join a room. Proves the client
   path works with the socket.io 4 client bundle. */

const { spawn } = require("child_process");
const path = require("path");
const { chromium } = require("playwright");
const { pbkdf2Sync } = require("node:crypto");

const ROOT = path.join(__dirname, "..");
const PORT = 6581;
const BASE = "http://localhost:" + PORT;
/* task 31: node mirror of client deriveRoomKeys (harness) */
const { roomKeys } = require("./harness");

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
        const iv = setInterval(() => { if(srvOut.includes("Express server started")) { clearTimeout(t); clearInterval(iv); res(); } }, 50);
    });

    const browser = await chromium.launch();
    const results = [];
    const check = (name, ok, detail) => { results.push({ name, ok, detail }); console.log((ok ? "PASS" : "FAIL") + " — " + name + (detail ? " (" + detail + ")" : "")); };
    /* soft(): a failed wait resolves false instead of aborting the run,
       so every check reports its own red/green state */
    const soft = async fn => { try { await fn(); return true; } catch { return false; } };

    try {
        const alice = await browser.newPage();
        const bob = await browser.newPage();
        const errors = { alice: [], bob: [] };
        alice.on("pageerror", e => errors.alice.push(String(e)));
        bob.on("pageerror", e => errors.bob.push(String(e)));

        await Promise.all([alice.goto(BASE), bob.goto(BASE)]);

        /* name alice */
        await alice.fill("#nameInput", "browser-alice");
        await alice.press("#nameInput", "Enter");
        await alice.waitForFunction(() => APP.name === "browser-alice" && APP.pubKey && APP.pubKey.length === 32, null, { timeout: 5000 });
        check("alice: name set + E2E keys generated", true, "pubKey 32 bytes");

        /* name bob */
        await bob.fill("#nameInput", "browser-bob");
        await bob.press("#nameInput", "Enter");
        await bob.waitForFunction(() => APP.name === "browser-bob" && APP.pubKey && APP.pubKey.length === 32, null, { timeout: 5000 });
        check("bob: name set + E2E keys generated", true);

        /* users list updates on both */
        await alice.waitForFunction(() => APP.users.some(u => u.name === "browser-bob"), null, { timeout: 5000 });
        check("alice sees bob in users list", true);

        /* A-3 (task 17): /msg body slicing — a recipient whose name is a
           substring of "/msg" must not corrupt the body. Red: the indexOf
           matches inside "/msg" itself and the body slices to "g ms …" */
        {
            const sub = await browser.newPage();
            sub.on("pageerror", e => errors.alice.push("sub: " + String(e).split("\n")[0]));
            await sub.goto(BASE);
            await sub.fill("#nameInput", "ms");
            await sub.press("#nameInput", "Enter");
            await sub.waitForFunction(() => APP.name === "ms", null, { timeout: 5000 });
            await alice.waitForFunction(() => APP.users.some(u => u.name === "ms"), null, { timeout: 5000 });
            await alice.fill("#chatInput", "/msg ms hello-substring");
            await alice.press("#chatInput", "Enter");
            await sub.waitForFunction(() => document.getElementById("browser-alice_tab"), null, { timeout: 5000 });
            await sub.evaluate(() => selectTab("browser-alice"));
            const a3delivered = await soft(() => sub.waitForFunction(() => {
                const t = document.getElementById("messages").textContent;
                return t.includes("hello-substring") || t.includes("g ms hello");
            }, null, { timeout: 5000 }));
            const a3 = a3delivered ? JSON.parse(await sub.evaluate(() => JSON.stringify({
                has: document.getElementById("messages").textContent.includes("hello-substring"),
                corrupt: document.getElementById("messages").textContent.includes("g ms hello")
            }))) : null;
            check("A-3: /msg to a substring-name recipient delivers the exact body",
                !!(a3 && a3.has && !a3.corrupt), JSON.stringify(a3));
            await sub.close();
        }

        /* DM: alice runs /msg browser-bob with text; tab opens and receives */
        await alice.fill("#chatInput", "/msg browser-bob hello-from-alice");
        await alice.press("#chatInput", "Enter");

        await alice.waitForFunction(() => APP.activeTab === "browser-bob", null, { timeout: 5000 });
        check("alice: DM tab opened", true);

        /* bob's page decrypts it into the messages pane (bob selects the tab) */
        await bob.waitForFunction(() => APP.users.some(u => u.name === "browser-alice" && APP.secrets[u.name]), null, { timeout: 5000 });
        await bob.evaluate(() => createTab("browser-alice", 1, true));
        await bob.waitForFunction(() => document.getElementById("messages").textContent.includes("hello-from-alice"), null, { timeout: 5000 });
        check("bob receives + decrypts DM", true);

        /* receipt checkmark back on alice */
        await alice.waitForFunction(() => document.getElementById("messages").innerHTML.includes("&#10003;") || document.getElementById("messages").textContent.includes("✓"), null, { timeout: 5000 });
        check("alice gets delivery receipt", true);

        /* B-1 (task 17): receipt persistence — the sent DM and its checkmark
           survive a tab round-trip. Red: the sent DM was never cached (the
           append condition excludes own DMs) and the receipt stored under
           receipt.recipient (= alice's own name, not the tab key), so the
           pane empties on switch-back */
        await alice.evaluate(() => selectTab("server"));
        await new Promise(r => setTimeout(r, 100));
        await alice.evaluate(() => selectTab("browser-bob"));
        const b1 = await alice.evaluate(() => {
            const v = APP.messages["browser-bob"];
            let count;
            if(!v) count = 0;
            else if(typeof v === "string") count = v.split("hello-from-alice").length - 1;
            else count = v.filter(m => m.html.includes("hello-from-alice")).length;
            return JSON.stringify({
                text: document.getElementById("messages").textContent.includes("hello-from-alice"),
                check: document.getElementById("messages").innerHTML.includes("&#10003;") || document.getElementById("messages").textContent.includes("✓"),
                count: count
            });
        });
        const b1v = JSON.parse(b1);
        check("B-1: sent DM + receipt checkmark persist across tab switch",
            b1v.text && b1v.check && b1v.count === 1, b1);

        /* B-1 (task 17) part 2: the cache write is replace-by-id, not
           append. Red: the pre-fix processReceipt APPENDS the updated HTML
           on every receipt (two synthetic receipts -> 3 copies); green:
           replace-by-id keeps exactly one entry. (The probe corrected the
           original review claim: receipt.recipient IS the right tab key —
           the real defects were append-only writes and the lost
           inactive-tab receipt.) */
        const b1b = JSON.parse(await alice.evaluate(() => {
            const countOf = x => typeof x === "string" ? x.split("hello-from-alice").length - 1
                : x.filter(m => m.html.includes("hello-from-alice")).length;
            const v = APP.messages["browser-bob"];
            const shape = Array.isArray(v) ? "array" : typeof v;
            const before = v ? countOf(v) : 0;
            const id = shape === "array" ? (v.find(m => m.html.includes("hello-from-alice")) || {}).id : null;
            /* the synthetic receipt mirrors the real shape: the processing
               client is the original sender, the tab is receipt.recipient */
            processReceipt({ messageid: id, sender: "browser-bob", recipient: "browser-bob" });
            processReceipt({ messageid: id, sender: "browser-bob", recipient: "browser-bob" });
            return JSON.stringify({ shape: shape, before: before, after: countOf(APP.messages["browser-bob"]) });
        }));
        check("B-1: duplicate receipts replace the cache entry, never append",
            b1b.shape === "array" && b1b.before === 1 && b1b.after === 1, JSON.stringify(b1b));

        /* room: alice joins #browserroom (open), bob joins, room message */
        await alice.fill("#chatInput", "/join browserroom");
        await alice.press("#chatInput", "Enter");
        await alice.waitForFunction(() => APP.rooms.some(r => r && r.room === "#browserroom"), null, { timeout: 5000 });
        check("alice joins room", true);

        await bob.fill("#chatInput", "/join browserroom");
        await bob.press("#chatInput", "Enter");
        await bob.waitForFunction(() => APP.activeTab === "#browserroom", null, { timeout: 5000 });
        check("bob joins room", true);

        /* room list renders sorted, no null entries (task 4) */
        await alice.fill("#chatInput", "/join aroom");
        await alice.press("#chatInput", "Enter");
        await alice.waitForFunction(() => APP.rooms.length === 2, null, { timeout: 5000 });
        const roomListOk = await alice.evaluate(() => {
            const names = APP.rooms.map(r => r && r.room);
            const sorted = [...names].sort();
            const rendered = [...DOM.roomList.querySelectorAll("[data-room]")].map(el => el.dataset.room);
            return JSON.stringify({ names, sorted, rendered,
                ok: names.every(Boolean) && JSON.stringify(names) === JSON.stringify(sorted)
                    && JSON.stringify(rendered) === JSON.stringify(sorted) });
        });
        const rl = JSON.parse(roomListOk);
        check("room list sorted + rendered, no nulls", rl.ok, roomListOk);

        await bob.fill("#chatInput", "room-msg-from-bob");
        await bob.press("#chatInput", "Enter");
        await alice.waitForFunction(() => {
            selectTab("#browserroom");
            return document.getElementById("messages").textContent.includes("room-msg-from-bob");
        }, null, { timeout: 5000 });
        check("alice receives room message", true);

        /* wire format (task 5): server-stored room message carries messageid, not id.
           (task 15 / B-17: the endpoint now requires the room verifier.
           task 31: browserroom is open, so its verifier is the HKDF-auth
           constant of ("", fixed salt "0"x32)) */
        const openRoom = roomKeys("", "0".repeat(32));
        const stored = await (await fetch(BASE + "/messages/browserroom?hash=" + openRoom.verifier)).json();
        const lastMsg = stored.messages[stored.messages.length - 1];
        check("room message wire format: messageid, no id",
            lastMsg.messageid !== undefined && lastMsg.id === undefined,
            JSON.stringify({ messageid: lastMsg.messageid, id: lastMsg.id }));

        /* task 31: the client's own half — the open room's wire verifier
           (not the enc key) equals the constant (the fetch above already
           proved the server stores it), and the rooms list still reports
           the room as open */
        const a1 = await alice.evaluate(() => ({
            verifier: APP.roomVerifiers["#browserroom"],
            encKey: APP.roomKeys["#browserroom"],
            open: (APP.rooms.find(r => r && r.room === "#browserroom") || {}).hash
        }));
        check("task31: open-room wire verifier = constant, enc key differs, flag open",
            a1.verifier === openRoom.verifier && a1.encKey === openRoom.encKey &&
            a1.encKey !== a1.verifier && a1.open === false,
            JSON.stringify(a1));

        /* DOM id (task 5): room messages get sr.id like DMs */
        check("room message has DOM id on receiver",
            await alice.evaluate(id => !!document.getElementById(id), lastMsg.messageid));

        /* history (tasks 5 + 14): a room message sent before carol joins
           decrypts from join history — history is the only persisted
           ciphertext. (Task 5's id-format legacy check is rewritten: the
           decision owner dropped the legacy path, and stored history dies
           with the deploy restart anyway. In the red run this encrypts and
           decrypts with the same pre-fix page, so it passes both ways.) */
        await alice.evaluate(() => {
            /* task 25 / A-4: the server now pins messageid to 64 hex —
               the injection uses the client's own id shape */
            const messageId = sha256.hex("history-msg-1");
            APP.socket.emit("message", {
                type: 2,
                message: encryptMessage("history-room-msg", messageId, APP.roomKeys["#browserroom"], "#browserroom", 2),
                messageid: messageId,
                recipient: "#browserroom",
                hash: APP.roomVerifiers["#browserroom"] /* task 31: verifier = wire hash */
            });
        });
        const carol = await browser.newPage();
        carol.on("pageerror", e => errors.bob.push("carol: " + String(e).split("\n")[0]));
        await carol.goto(BASE);
        await carol.fill("#nameInput", "browser-carol");
        await carol.press("#nameInput", "Enter");
        await carol.waitForFunction(() => typeof APP !== "undefined" && APP.name === "browser-carol" && APP.keys && APP.keys.p.length === 32, null, { timeout: 5000 });
        await carol.fill("#chatInput", "/join browserroom");
        await carol.press("#chatInput", "Enter");
        await carol.waitForFunction(() => document.getElementById("messages").textContent.includes("history-room-msg"), null, { timeout: 5000 });
        check("history: room message decrypts from join history", true);

        /* --- task 12 / wave 2: rendering hardening --- */

        /* B-1/X-1 DM: encrypted XSS payload renders as text, never as element.
           bob's active tab is #browserroom by now — select the DM tab so the
           assertion also exercises the APP.messages cache re-render path */
        const dmPayload = "<img src=x onerror=window.__xss=1>";
        await alice.fill("#chatInput", "/msg browser-bob " + dmPayload);
        await alice.press("#chatInput", "Enter");
        const dmText = await soft(async () => {
            await bob.evaluate(() => selectTab("browser-alice"));
            await bob.waitForFunction(() => document.getElementById("messages").textContent.includes("<img src=x"), null, { timeout: 5000 });
        });
        await new Promise(r => setTimeout(r, 300)); /* let a fired onerror land */
        const xssDm = await bob.evaluate(payload => {
            const pane = document.getElementById("messages");
            return JSON.stringify({
                asText: pane.textContent.includes(payload),
                elements: pane.querySelectorAll("img").length,
                fired: !!window.__xss
            });
        }, dmPayload);
        const xd = JSON.parse(xssDm);
        check("B-1: DM XSS payload renders as text", dmText && xd.asText && xd.elements === 0 && !xd.fired, xssDm);

        /* B-1/X-1 room path: same payload through the room message flow */
        await alice.evaluate(() => selectTab("#browserroom"));
        await alice.fill("#chatInput", dmPayload);
        await alice.press("#chatInput", "Enter");
        const roomText = await soft(() => alice.waitForFunction(() => document.getElementById("messages").textContent.includes("<img src=x"), null, { timeout: 5000 }));
        await new Promise(r => setTimeout(r, 300));
        const xssRoom = await alice.evaluate(payload => {
            const pane = document.getElementById("messages");
            return JSON.stringify({
                asText: pane.textContent.includes(payload),
                elements: pane.querySelectorAll("img").length,
                fired: !!window.__roomxss
            });
        }, dmPayload);
        const xr = JSON.parse(xssRoom);
        check("B-1: room XSS payload renders as text", roomText && xr.asText && xr.elements === 0 && !xr.fired, xssRoom);

        /* B-2/X-2 tab: createTab renders a crafted name as a text label */
        const tabXss = await alice.evaluate(() => {
            const name = "<svg onload=window.__tabxss=1>";
            createTab(name, 2, false);
            const t = document.getElementById(name + "_tab");
            const label = t && t.firstElementChild;
            const out = JSON.stringify({
                exists: !!t,
                text: label ? label.textContent : null,
                elements: label ? label.childElementCount : -1,
                fired: !!window.__tabxss
            });
            closeTab(name, false);
            return out;
        });
        const xt = JSON.parse(tabXss);
        check("B-2: crafted tab name renders as text", xt.exists && xt.elements === 0 && !xt.fired && xt.text === "<svg onload=window.__tabxss=1>", tabXss);

        /* B-2/X-2 server charset: raw socket joins a markup room name -> rejected */
        {
            const { createHash } = require("node:crypto");
            const raw = require("socket.io-client")(BASE, { reconnection: false, transport: "websocket" });
            const rawResult = await new Promise((resolve, reject) => {
                const t = setTimeout(() => reject(new Error("raw socket timeout")), 5000);
                raw.on("init", () => {
                    raw.emit("set name", "charset-probe", () => {
                        raw.emit("join room", "#<svg onload=x>",
                            createHash("sha256").update("").digest("hex"),
                            result => { clearTimeout(t); resolve(result); });
                    });
                });
            });
            check("B-2: raw-socket markup room name rejected server-side",
                rawResult && rawResult.success === false && /room name can only contain/.test(rawResult.message.message),
                rawResult && rawResult.message.message);
            raw.close();
        }

        /* B-23/T-8: missing-arg commands get the error message, no pageerror */
        await alice.fill("#chatInput", "/join");
        await alice.press("#chatInput", "Enter");
        const b23a = await soft(() => alice.waitForFunction(() => document.getElementById("messages").textContent.includes("invalid command or missing parameter"), null, { timeout: 5000 }));
        await alice.fill("#chatInput", "/msg");
        await alice.press("#chatInput", "Enter");
        await new Promise(r => setTimeout(r, 300));
        const msgCount = await alice.evaluate(() =>
            document.getElementById("messages").textContent.split("invalid command or missing parameter").length - 1);
        check("B-23: /join and /msg with no argument show the error", b23a && msgCount >= 2, "occurrences: " + msgCount);

        /* A-2 (task 17): over-length room name error names the limit.
           Red: string-concat precedence makes it "longer than NaN characters" */
        await alice.fill("#chatInput", "/join " + "#a".repeat(25));
        await alice.press("#chatInput", "Enter");
        const a2seen = await soft(() => alice.waitForFunction(
            () => /longer than (\d+|NaN) characters/.test(document.getElementById("messages").textContent), null, { timeout: 5000 }));
        const a2raw = a2seen ? await alice.evaluate(() => {
            const t = document.getElementById("messages").textContent;
            return JSON.stringify({ ok: t.includes("longer than 20 characters"), nan: t.includes("NaN characters") });
        }) : null;
        const a2v = a2raw && JSON.parse(a2raw);
        check("A-2: over-length /join error names the limit, not NaN",
            !!(a2v && a2v.ok && !a2v.nan), a2raw);

        /* --- task 13 / wave 3: key fingerprints --- */

        /* B-3/1: every user row renders a fingerprint = first 8 hex of
           sha256(pubKey) — expected computed in node, independently */
        {
            const { createHash } = require("node:crypto");
            const users = await alice.evaluate(() => APP.users.map(u => ({ name: u.name, pubKey: u.pubKey })));
            const expected = users.map(u => createHash("sha256").update(Buffer.from(u.pubKey)).digest("hex").slice(0, 8)).sort();
            const rendered = await alice.evaluate(() =>
                [...DOM.userList.querySelectorAll(".fingerprint")].map(e => e.textContent).sort());
            check("B-3: user rows render node-computed fingerprints",
                rendered.length === users.length && JSON.stringify(rendered) === JSON.stringify(expected),
                JSON.stringify({ expected, rendered }));
        }

        /* B-3/2: stability across reload — bob's keys persist, fp unchanged,
           and alice's list keeps showing it */
        {
            const bobFpBefore = await bob.evaluate(() => sha256.hex(APP.pubKey).slice(0, 8));
            await bob.reload();
            await bob.waitForFunction(() => typeof APP !== "undefined" && APP.name === "browser-bob" && APP.pubKey && APP.pubKey.length === 32, null, { timeout: 8000 });
            const bobFpAfter = await bob.evaluate(() => sha256.hex(APP.pubKey).slice(0, 8));
            const aliceSees = await alice.evaluate(fp => {
                const row = [...DOM.userList.querySelectorAll(".fingerprint")].find(e => e.parentElement.dataset.name === "browser-bob");
                return row ? row.textContent : null;
            }, bobFpBefore);
            check("B-3: fingerprint stable across reload (bob) and visible to alice",
                bobFpBefore === bobFpAfter && aliceSees === bobFpBefore,
                JSON.stringify({ bobFpBefore, bobFpAfter, aliceSees }));
        }

        /* B-3/3: TOFU — tamper bob's cached fingerprint, reload alice, the
           change warns and the cache corrects itself */
        {
            await alice.evaluate(() => {
                const cache = JSON.parse(localStorage.getItem("mechat.fp") || "{}");
                cache["browser-bob"] = "deadbeef";
                localStorage.setItem("mechat.fp", JSON.stringify(cache));
            });
            await alice.reload();
            await alice.waitForFunction(() => typeof APP !== "undefined" && APP.name === "browser-alice", null, { timeout: 8000 });
            const warned = await soft(() => alice.waitForFunction(
                () => document.getElementById("messages").textContent.includes("fingerprint changed"), null, { timeout: 5000 }));
            await new Promise(r => setTimeout(r, 200));
            const tofu = await alice.evaluate(() => JSON.stringify({
                pane: document.getElementById("messages").textContent,
                cache: JSON.parse(localStorage.getItem("mechat.fp") || "{}")["browser-bob"],
                real: sha256.hex(APP.users.find(u => u.name === "browser-bob").pubKey).slice(0, 8)
            }));
            const tf = JSON.parse(tofu);
            check("B-3: TOFU warns on changed fingerprint and corrects cache",
                warned && tf.pane.includes("fingerprint changed") && tf.pane.includes("deadbeef") && tf.cache === tf.real,
                "warned=" + warned + " cache=" + tf.cache + " real=" + tf.real);
        }

        /* B-3/4: logout clears identity — cookie, keys, fp cache; name prompt back */
        {
            const loggedOut = await soft(async () => {
                await alice.click("#logout");
                await alice.waitForFunction(() => typeof APP !== "undefined" && APP.name === "", null, { timeout: 8000 });
            });
            const identity = loggedOut ? await alice.evaluate(() => JSON.stringify({
                cookie: document.cookie.includes("name="),
                keys: localStorage.getItem("mechat.keys.browser-alice"),
                fp: localStorage.getItem("mechat.fp"),
                promptVisible: !document.getElementById("chatInputArea") || document.getElementById("chatInputArea").hidden
            })) : null;
            const idn = identity && JSON.parse(identity);
            check("B-3: logout clears identity and restores the name prompt",
                loggedOut && idn && !idn.cookie && !idn.keys && !idn.fp && idn.promptVisible,
                identity || "logout click failed");
        }

        /* B-3/5: re-login after logout — fresh identity works, DM round-trips,
           no spurious fingerprint warning.
           Timing: the re-key propagates via the 100ms-coalesced users
           broadcast — wait for bob's list to carry alice's NEW fingerprint
           before sending, or the DM races ahead of bob's secret update and
           fails MAC against the stale secret (documented race, wave 4
           territory to version keys). Bob's tab is also selected so the
           assertion sees the render, not just the cache. */
        {
            const flow = await soft(async () => {
                await alice.fill("#nameInput", "browser-alice");
                await alice.press("#nameInput", "Enter");
                await alice.waitForFunction(() => APP.name === "browser-alice" && APP.pubKey && APP.pubKey.length === 32, null, { timeout: 8000 });
            });
            const aliceFp = await alice.evaluate(() => fingerprint(APP.pubKey));
            const relogin = flow && await soft(async () => {
                await bob.waitForFunction(fp => {
                    const u = APP.users.find(x => x.name === "browser-alice");
                    return u && fingerprint(u.pubKey) === fp;
                }, aliceFp, { timeout: 5000 });
                await alice.fill("#chatInput", "/msg browser-bob relogin-hello");
                await alice.press("#chatInput", "Enter");
                await bob.evaluate(() => selectTab("browser-alice"));
                await bob.waitForFunction(() => document.getElementById("messages").textContent.includes("relogin-hello"), null, { timeout: 5000 });
            });
            const spurious = await alice.evaluate(() =>
                document.getElementById("messages").textContent.includes("fingerprint changed"));
            check("B-3: re-login after logout works with no spurious warning", !!relogin && !spurious,
                "flow=" + flow + " delivered=" + relogin + " spuriousWarning=" + spurious);
        }

        /* --- task 14 / wave 4: wire format v2 ---
           node implements the format independently (node:crypto) — the wire
           format is externally verifiable, not a mirror of the client code */
        const nodeV2 = {
            decrypt (ctHex, messageId, secret, recipient, type) {
                const crypto = require("node:crypto");
                const ct = Buffer.from(ctHex, "hex");
                const body = ct.subarray(0, ct.length - 32);
                const mac = ct.subarray(ct.length - 32);
                const ctx = recipient + "|" + type + "|" + messageId + "|";
                const expect = crypto.createHmac("sha256", Buffer.from(secret, "utf8"))
                    .update(ctx + body.toString("hex")).digest();
                if(!expect.equals(mac)) throw new Error("node v2: MAC mismatch");
                let pad = "", counter = 0;
                while(Buffer.from(pad, "hex").length < body.length) {
                    pad += crypto.createHash("sha256").update(messageId + counter + secret, "utf8").digest("hex");
                    counter++;
                }
                const padBytes = Buffer.from(pad, "hex");
                const plain = Buffer.alloc(body.length);
                for(let i = 0; i < body.length; i++) plain[i] = body[i] ^ padBytes[i];
                const len = (plain[0] << 8) | plain[1];
                return plain.subarray(2, 2 + len).toString("utf8");
            }
        };
        const macOk = (ctHex, messageId, secret, recipient, type) => {
            try { nodeV2.decrypt(ctHex, messageId, secret, recipient, type); return true; }
            catch { return false; }
        };
        const ioClient = require("socket.io-client");

        /* B-5/K-2: DM secrets are HKDF output, not bare sha256.hex(Z) */
        {
            const hk = await alice.evaluate(() => {
                const peer = APP.users.find(u => u.name === "browser-bob");
                const bare = sha256.hex(curve25519.sharedSecret([], APP.keys.k, peer.pubKey).Z);
                return JSON.stringify({ bare: bare === APP.secrets["browser-bob"], len: (APP.secrets["browser-bob"] || "").length });
            });
            const hkv = JSON.parse(hk);
            check("B-5: DM secret is HKDF output, not bare sha256(Z)", hkv.len === 64 && !hkv.bare, hk);
        }

        /* B-8/C-4: cipher round-trips are exact — trim, spaces-only, doubles, unicode */
        {
            const rt = await alice.evaluate(() => {
                const id = "rt-1", secret = "abc123";
                const roundtrip = m => decryptMessage(encryptMessage(m, id, secret, "rt-target", 1), id, secret, "rt-target", 1);
                return JSON.stringify([
                    roundtrip("hello  wire"),
                    roundtrip("  spaced  "),
                    roundtrip("   "),
                    roundtrip("héllo → ✓")
                ]);
            });
            const rtv = JSON.parse(rt);
            check("B-8: cipher round-trip exact (spaces, unicode)",
                rtv[0] === "hello  wire" && rtv[1] === "  spaced  " && rtv[2] === "   " && rtv[3] === "héllo → ✓", rt);
        }

        /* capture sent envelopes on both pages (wire snapshots at emit time).
           NB: forward ALL arguments — a (ev, data)-shaped wrapper silently
           truncates join room's (room, hash, cb) and the task-11 hash guard
           rejects the join. */
        for(const page of [alice, bob]) {
            await page.evaluate(() => {
                const orig = APP.socket.emit.bind(APP.socket);
                window.__sent = [];
                APP.socket.emit = function (ev) {
                    if(ev === "message" && arguments[1] && typeof arguments[1] === "object") window.__sent.push(JSON.parse(JSON.stringify(arguments[1])));
                    return orig.apply(APP.socket, arguments);
                };
            });
        }

        /* B-4/N-1/C-2 on the wire: raw probe receives alice's DM; node's
           independent v2 decrypts it exactly; wrong context fails */
        {
            const probe = ioClient(BASE, { reconnection: false });
            const probeMsg = new Promise(resolve => probe.on("message", m => {
                if(m.type === 1 && m.recipient === "wire-probe") resolve(m);
            }));
            await new Promise((res, rej) => {
                const t = setTimeout(() => rej(new Error("probe init timeout")), 5000);
                probe.on("init", () => { clearTimeout(t); res(); });
            });
            await new Promise(res => probe.emit("set name", "wire-probe", res));
            /* a keyless user is filtered out of the users list — give the
               probe a pubkey like a real client does, so alice derives a
               secret for it */
            await new Promise(res => probe.emit("set pubkey", Array.from({ length: 32 }, (_, i) => i + 1), res));
            await alice.waitForFunction(() => APP.users.some(u => u.name === "wire-probe"), null, { timeout: 5000 });

            await alice.fill("#chatInput", "/msg wire-probe hello  wire");
            await alice.press("#chatInput", "Enter");
            const env = await Promise.race([probeMsg, new Promise(r => setTimeout(() => r(null), 5000))]);
            const ok = await soft(async () => {
                if(!env) throw new Error("no wire envelope");
                const secret = await alice.evaluate(() => APP.secrets["wire-probe"]);
                const hexOk = /^[0-9a-f]+$/.test(env.message) && env.messageid;
                const text = nodeV2.decrypt(env.message, env.messageid, secret, "wire-probe", 1);
                const bindR = macOk(env.message, env.messageid, secret, "browser-bob", 1);
                const bindT = macOk(env.message, env.messageid, secret, "wire-probe", 2);
                check("B-4: DM wire envelope decrypts under independent node v2 (exact text)",
                    hexOk && text === "hello  wire",
                    JSON.stringify({ hexOk, text }));
                check("C-2: context binding — wrong recipient/type fail the MAC",
                    !bindR && !bindT, JSON.stringify({ wrongRecipientPasses: bindR, wrongTypePasses: bindT }));
            });
            probe.close();
            if(!ok) check("B-4: DM wire probe delivered", false, "probe or envelope failed");
        }

        /* B-6/K-2 + R-2: pbkdf2Sha256 matches node's pbkdf2Sync (vector
           cross-check — the JS impl is externally verifiable like the v2
           wire format) */
        {
            const saltHex = "ab".repeat(16);
            const clientVec = await alice.evaluate(s => typeof pbkdf2Sha256 === "function" ? pbkdf2Sha256("P@ssw0rd!", s) : null, saltHex);
            const nodeVec = pbkdf2Sync("P@ssw0rd!", Buffer.from(saltHex, "hex"), 50000, 32, "sha256").toString("hex");
            check("B-6: pbkdf2Sha256 matches node pbkdf2Sync (50k)", clientVec === nodeVec && !!clientVec,
                "client=" + clientVec + " node=" + nodeVec);
        }

        /* N-1 + B-6 + task 31: room MAC/encryption key is the HKDF enc
           output of PBKDF2(pass, salt) — the captured room ct decrypts
           under node's HKDF-derived enc key, and its wire `hash` is the
           separate HKDF verifier (which must NOT decrypt it), salt fetched
           over the room info event */
        {
            await alice.fill("#chatInput", "/join pwroom P@ssw0rd!");
            await alice.press("#chatInput", "Enter");
            const joined = await soft(() => alice.waitForFunction(() => APP.rooms.some(r => r && r.room === "#pwroom"), null, { timeout: 5000 }));
            let n1ok = false, n1detail = "join failed";
            if(!joined) {
                const dbg = await alice.evaluate(() => JSON.stringify({ rooms: APP.rooms.map(r => r && r.room), pane: document.getElementById("messages").textContent.slice(-300) }));
                console.log("N-1 join debug:", dbg);
            }
            else {
                await alice.evaluate(() => selectTab("#pwroom"));
                await alice.fill("#chatInput", "/msg #pwroom secret-room-msg");
                await alice.press("#chatInput", "Enter");
                await new Promise(r => setTimeout(r, 500));
                const n1 = await alice.evaluate(() => {
                    const env = (window.__sent || []).filter(m => m.recipient === "#pwroom" && /^[0-9a-f]+$/.test(m.message || "")).pop();
                    return env ? JSON.stringify(env) : null;
                });
                if(n1) {
                    const env = JSON.parse(n1);
                    const salt = await alice.evaluate(() => new Promise(res => {
                        const t = setTimeout(() => res(null), 2000);
                        APP.socket.emit("room info", "#pwroom", r => { clearTimeout(t); res(r && r.salt); });
                    }));
                    if(!salt) n1detail = "no room info salt";
                    else {
                        const derived = roomKeys("P@ssw0rd!", salt);
                        let verifierDecrypts = false;
                        try { nodeV2.decrypt(env.message, env.messageid, derived.verifier, "#pwroom", 2); verifierDecrypts = true; } catch(e) {}
                        try {
                            const text = nodeV2.decrypt(env.message, env.messageid, derived.encKey, "#pwroom", 2);
                            n1ok = text === "secret-room-msg" && env.hash === derived.verifier && !verifierDecrypts;
                            n1detail = "salt=" + salt + " text=" + text + " wireHash=verifier:" + (env.hash === derived.verifier) + " verifierDecrypts:" + verifierDecrypts;
                        }
                        catch(e) { n1detail = e.message + " salt=" + salt; }
                    }
                }
                else n1detail = "no envelope captured";
            }
            check("N-1+B-6+task31: room ct decrypts under HKDF enc key only, wire hash is verifier (node verifies)", n1ok, n1detail);
        }

        /* B-6: password-room history decrypts for a fresh joiner — after
           the N-1 block, which creates #pwroom and posts the message */
        {
            await carol.fill("#chatInput", "/join pwroom P@ssw0rd!");
            await carol.press("#chatInput", "Enter");
            const okc = await soft(() => carol.waitForFunction(
                () => document.getElementById("messages").textContent.includes("secret-room-msg"), null, { timeout: 8000 }));
            check("B-6: password-room history decrypts for a fresh joiner", okc, "carol joined #pwroom");
        }

        /* B-16/N-5: /me goes on the wire as ciphertext and renders for a peer */
        {
            await bob.fill("#chatInput", "/join browserroom");
            await bob.press("#chatInput", "Enter");
            const bobIn = await soft(() => bob.waitForFunction(() => APP.activeTab === "#browserroom", null, { timeout: 5000 }));
            await alice.fill("#chatInput", "/join browserroom");
            await alice.press("#chatInput", "Enter");
            await new Promise(r => setTimeout(r, 300));
            await alice.evaluate(() => selectTab("#browserroom"));
            await alice.fill("#chatInput", "/me waves");
            await alice.press("#chatInput", "Enter");
            await new Promise(r => setTimeout(r, 400));
            const meWire = await alice.evaluate(() => {
                const env = (window.__sent || []).filter(m => m.type === 3).pop();
                return env ? JSON.stringify({ hex: /^[0-9a-f]+$/.test(env.message), hasPlaintext: (env.message || "").includes("waves"), mid: !!env.messageid, recipient: env.recipient }) : null;
            });
            if(!meWire) {
                const dbg = await alice.evaluate(() => JSON.stringify({
                    activeTab: APP.activeTab,
                    roomVerifiers: Object.keys(APP.roomVerifiers),
                    secrets: Object.keys(APP.secrets),
                    sent: (window.__sent || []).map(m => m.type + ":" + m.recipient)
                }));
                console.log("ME debug:", dbg);
            }
            const meRender = bobIn && await soft(() => bob.waitForFunction(
                () => document.getElementById("messages").textContent.includes("waves"), null, { timeout: 5000 }));
            const mw = meWire && JSON.parse(meWire);
            check("B-16: /me is ciphertext on the wire and renders for a peer",
                !!mw && mw.hex && !mw.hasPlaintext && mw.mid && mw.recipient === "#browserroom" && meRender,
                (meWire || "no type-3 envelope") + " render=" + meRender);
        }

        /* B-15/N-4: client caps by UTF-8 bytes, not chars — 20000 two-byte
           chars (40000 bytes) get the clear local error before the wire */
        {
            await alice.evaluate(() => selectTab("browser-bob"));
            await alice.fill("#chatInput", "é".repeat(20000));
            await alice.press("#chatInput", "Enter");
            const byteCap = await soft(() => alice.waitForFunction(
                () => document.getElementById("messages").textContent.includes("16384 bytes"), null, { timeout: 5000 }));
            check("B-15: multibyte overflow gets the client byte-cap error", byteCap, "byte cap message");
        }

        /* --- task 21 / wave 6: file transfer --- */
        {
            const fsx = require("node:fs");
            const { createHash: h256 } = require("node:crypto");
            const TMP = "/tmp/opencode";
            fsx.mkdirSync(TMP, { recursive: true });

            /* find the rx indicator on a registry row (bob-side helper) */
            const readyFor = name => `(() => {
                const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === ${JSON.stringify(name)});
                return row ? row.parentNode.querySelector(".fileIndRx") : null;
            })()`;

            /* F-0: the send icon renders on peer rows, not on my own */
            const iconState = await alice.evaluate(() => JSON.stringify({
                bob: !!document.querySelector('span[data-name="browser-bob"] .fileSend'),
                mine: !!document.querySelector('span[data-name="' + APP.name + '"] .fileSend')
            }));
            const ics = JSON.parse(iconState);
            check("F-0: registry rows render the send icon (peers yes, self no)", ics.bob && !ics.mine, iconState);

            /* F-1: the real user path — click the icon, filechooser, send.
               Receiver: indicator appears, turns ready, click downloads
               byte-identical file with the unicode filename */
            const noteContent = Buffer.from("uplink note ✨ — task 21\n".repeat(10));
            const notePath = TMP + "/task21-note-src.txt";
            fsx.writeFileSync(notePath, noteContent);

            const [fc] = await Promise.all([
                alice.waitForEvent("filechooser"),
                alice.click('span[data-name="browser-bob"] .fileSend')
            ]);
            await fc.setFiles(notePath);

            const f1ready = await soft(() => bob.waitForFunction(
                new Function("return (" + readyFor("browser-alice") + ") && (" + readyFor("browser-alice") + ").classList.contains('fileIndReady')"),
                null, { timeout: 10000 }));
            check("F-1: filechooser send → receiver indicator turns ready", f1ready);

            if(f1ready) {
                const [dl] = await Promise.all([
                    bob.waitForEvent("download"),
                    bob.evaluate(src => {
                        const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-alice");
                        row.parentNode.querySelector(".fileIndReady").click();
                    })
                ]);
                const dlPath = TMP + "/task21-note-dl.txt";
                await dl.saveAs(dlPath);
                const same = fsx.readFileSync(dlPath).equals(noteContent);
                check("F-1: download is byte-identical, filename preserved",
                    same && dl.suggestedFilename() === "task21-note-src.txt",
                    "bytes=" + same + " name=" + dl.suggestedFilename());
            }
            else check("F-1: download is byte-identical, filename preserved", false, "indicator never turned ready");

            /* F-2: multi-chunk 700KB random file — 11 chunks through the
               ack window; hash compared against node's, not the client's */
            const bigContent = require("node:crypto").randomBytes(700 * 1024);
            const bigHash = h256("sha256").update(bigContent).digest("hex");
            await alice.evaluate(b64 => {
                const bin = atob(b64), bytes = new Uint8Array(bin.length);
                for(let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                filesSend("browser-bob", new File([bytes], "quarterly report ✨.bin"));
            }, bigContent.toString("base64"));

            const f2ready = await soft(() => bob.waitForFunction(
                title => {
                    const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-alice");
                    const ind = row && row.parentNode.querySelector(".fileIndReady");
                    return ind && ind.title.includes("quarterly");
                },
                null, { timeout: 20000 }));
            check("F-2: 700KB multi-chunk transfer completes", f2ready);

            if(f2ready) {
                const [dl] = await Promise.all([
                    bob.waitForEvent("download"),
                    bob.evaluate(() => {
                        const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-alice");
                        row.parentNode.querySelector(".fileIndReady").click();
                    })
                ]);
                const dlPath = TMP + "/task21-big-dl.bin";
                await dl.saveAs(dlPath);
                const same = h256("sha256").update(fsx.readFileSync(dlPath)).digest("hex") === bigHash;
                check("F-2: 700KB download hashes identical (node-computed)",
                    same && dl.suggestedFilename() === "quarterly report ✨.bin",
                    "sha256 match=" + same + " name=" + dl.suggestedFilename());
            }
            else check("F-2: 700KB download hashes identical (node-computed)", false, "never turned ready");

            /* F-3: tampered chunk fails the MAC and aborts cleanly — bob
               wraps his own file:chunk listener once (socket.off/on, the
               fx LESSONS pattern) and flips one hex char of ct */
            const rxBefore = await bob.evaluate(() => Object.keys(FILES.rx).length);
            await bob.evaluate(() => {
                window.__tamperOnce = true;
                const orig = filesOnChunk;
                APP.socket.off("file:chunk", orig);
                APP.socket.on("file:chunk", function (f) {
                    if(window.__tamperOnce) {
                        window.__tamperOnce = false;
                        f.ct = f.ct.slice(0, 20) + (f.ct[20] === "a" ? "b" : "a") + f.ct.slice(21);
                    }
                    orig(f);
                });
            });
            const tamperContent = Buffer.from("tamper-me ✨\n".repeat(50));
            await alice.evaluate(b64 => {
                const bin = atob(b64), bytes = new Uint8Array(bin.length);
                for(let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                filesSend("browser-bob", new File([bytes], "tamper.bin"));
            }, tamperContent.toString("base64"));

            const f3 = await soft(() => bob.waitForFunction(
                () => document.getElementById("messages").textContent.includes("failed authentication"), null, { timeout: 10000 }));
            await new Promise(r => setTimeout(r, 400));
            const rxAfter = await bob.evaluate(() => Object.keys(FILES.rx).length);
            /* rxBefore is captured pre-send: the tampered transfer adds one
               entry and the abort removes it — net zero, no orphan left */
            check("F-3: tampered chunk fails MAC, transfer aborts", f3 && rxAfter === rxBefore,
                "authFail=" + f3 + " rxBefore=" + rxBefore + " rxAfter=" + rxAfter);

            /* F-4: recovery — the same send, untampered, completes again */
            await alice.evaluate(b64 => {
                const bin = atob(b64), bytes = new Uint8Array(bin.length);
                for(let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                filesSend("browser-bob", new File([bytes], "tamper.bin"));
            }, tamperContent.toString("base64"));
            const f4 = await soft(() => bob.waitForFunction(
                () => {
                    const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-alice");
                    const ind = row && row.parentNode.querySelector(".fileIndReady");
                    return ind && ind.title.includes("tamper.bin");
                }, null, { timeout: 10000 }));
            check("F-4: resend after abort completes (clean recovery)", f4);

            /* F-5: over-50MB is rejected locally before the wire */
            await alice.evaluate(() => filesSend("browser-bob", {
                size: FILES.MAX + 1, name: "huge.bin",
                slice: () => ({ arrayBuffer: () => Promise.resolve(new ArrayBuffer(0)) })
            }));
            const f5 = await soft(() => alice.waitForFunction(
                () => document.getElementById("messages").textContent.includes("can not be larger than 52428800"), null, { timeout: 5000 }));
            check("F-5: >50MB file gets the local cap error", f5, "cap message seen");

            /* F-6: sender cancel — click the live ⬆ indicator mid-transfer;
               tx dies locally, file:cancel relays, bob's rx entry is dropped
               (begin-then-cancel order at bob makes the net count exact).
               20MB on purpose: 320 chunks = ~2.6s past the 64-chunk burst —
               4MB fit the burst entirely and finished before the click. */
            const cancelContent = require("node:crypto").randomBytes(20 * 1024 * 1024);
            const sendCancelMe = () => alice.evaluate(b64 => {
                const bin = atob(b64), bytes = new Uint8Array(bin.length);
                for(let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                filesSend("browser-bob", new File([bytes], "cancel-me.bin"));
            }, cancelContent.toString("base64"));
            const rxBefore6 = await bob.evaluate(() => Object.keys(FILES.rx).length);
            await sendCancelMe();
            const f6 = await soft(async () => {
                /* name-keyed, not length-keyed: a prior completed tx may sit
                   in FILES.tx for its 5s "sent ✓" window (F-4 does) */
                await alice.waitForFunction(() =>
                    Object.keys(FILES.tx).some(k => FILES.tx[k].name === "cancel-me.bin"), null, { timeout: 5000 });
                await alice.evaluate(() => {
                    const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-bob");
                    row.parentNode.querySelector(".fileIndTx").click();
                });
                await alice.waitForFunction(() =>
                    !Object.keys(FILES.tx).some(k => FILES.tx[k].name === "cancel-me.bin"), null, { timeout: 5000 });
            });
            await new Promise(r => setTimeout(r, 800)); /* let the relayed cancel land at bob */
            const rxAfter6 = await bob.evaluate(() => Object.keys(FILES.rx).length);
            const noReady6 = await alice.evaluate(() =>
                ![...document.querySelectorAll(".fileIndRx, .fileIndTx")].some(e => (e.title || "").includes("cancel-me")));
            check("F-6: sender cancel kills tx locally and rx at the peer",
                f6 && rxAfter6 === rxBefore6 && noReady6,
                "clicked=" + f6 + " rx " + rxBefore6 + "→" + rxAfter6 + " staleIndicator=" + !noReady6);

            /* F-7: receiver cancel — bob clicks the live ⬇ indicator; rx dies
               locally, the sender's tx aborts via the relayed cancel */
            await sendCancelMe();
            const f7 = await soft(async () => {
                await bob.waitForFunction(() =>
                    Object.keys(FILES.rx).some(k => FILES.rx[k].name === "cancel-me.bin"), null, { timeout: 5000 });
                await bob.evaluate(() => {
                    const id = Object.keys(FILES.rx).find(k => FILES.rx[k].name === "cancel-me.bin");
                    const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-alice");
                    row.parentNode.querySelector(".fileIndRx").click();
                });
                await bob.waitForFunction(() =>
                    !Object.keys(FILES.rx).some(k => FILES.rx[k].name === "cancel-me.bin"), null, { timeout: 5000 });
            });
            const f7b = await soft(() => alice.waitForFunction(
                () => !Object.keys(FILES.tx).some(k => FILES.tx[k].name === "cancel-me.bin"), null, { timeout: 5000 }));
            check("F-7: receiver cancel kills rx locally and tx at the sender", f7 && f7b,
                "bobClicked=" + f7 + " aliceAborted=" + f7b);

            /* F-8: download cleanup — after the save click the indicator and
               the rx entry are gone (no stale ⬇), and the bytes still match */
            const note2 = Buffer.from("cleanup check ✨\n".repeat(8));
            await alice.evaluate(b64 => {
                const bin = atob(b64), bytes = new Uint8Array(bin.length);
                for(let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                filesSend("browser-bob", new File([bytes], "cleanup.bin"));
            }, note2.toString("base64"));
            const f8ready = await soft(() => bob.waitForFunction(() => {
                const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-alice");
                const ind = row && row.parentNode.querySelector(".fileIndReady");
                return ind && ind.title.includes("cleanup.bin");
            }, null, { timeout: 10000 }));
            let f8clean = false, f8bytes = false;
            if(f8ready) {
                const [dl] = await Promise.all([
                    bob.waitForEvent("download"),
                    bob.evaluate(() => {
                        const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-alice");
                        row.parentNode.querySelector(".fileIndReady").click();
                    })
                ]);
                const dlPath = TMP + "/task21-cleanup-dl.bin";
                await dl.saveAs(dlPath);
                f8bytes = fsx.readFileSync(dlPath).equals(note2);
                f8clean = await bob.evaluate(() => {
                    const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-alice");
                    const ind = row && row.parentNode.querySelector(".fileIndRx");
                    return !ind && !Object.keys(FILES.rx).some(k => FILES.rx[k].name === "cleanup.bin");
                });
            }
            check("F-8: download click cleans indicator + rx entry, bytes intact",
                f8ready && f8clean && f8bytes, "ready=" + f8ready + " clean=" + f8clean + " bytes=" + f8bytes);
        }

        /* task 30: the ‹ registry back button is mobile-only — desktop must
           never show it (red before: the display:none rule lived only inside
           the ≤640px query, so desktop rendered a default button) */
        const deskBack = await alice.evaluate(() => getComputedStyle(document.getElementById("backToList")).display);
        check("D-1: desktop hides the registry back button", deskBack === "none", deskBack);

        /* task 28: mobile layout gate at 390×844 — the ≤640px media query is
           now checked by the gate itself, not just ad-hoc evidence scripts */
        const mob = await browser.newPage();
        mob.on("pageerror", e => errors.alice.push("mob: " + String(e)));
        await mob.setViewportSize({ width: 390, height: 844 });
        await mob.goto(BASE);
        const vp = await mob.evaluate(() => document.querySelector('meta[name="viewport"]').content);
        check("M-1: viewport meta no longer locks zoom", !/user-scalable|maximum-scale/.test(vp), vp);
        const ovf = await mob.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
        check("M-2: no horizontal overflow at 390×844", ovf);
        const nameFs = await mob.evaluate(() => parseFloat(getComputedStyle(DOM.nameInput).fontSize));
        check("M-3: mobile nameInput font ≥16px (no focus-zoom needed)", nameFs >= 16, nameFs + "px");
        await mob.fill("#nameInput", "mobile-guy");
        await mob.press("#nameInput", "Enter");
        await mob.waitForFunction(() => APP.name === "mobile-guy", null, { timeout: 5000 });
        const listView = await mob.evaluate(() =>
            document.body.dataset.view === "list" &&
            getComputedStyle(document.getElementById("chatText")).display === "none" &&
            getComputedStyle(document.getElementById("chatList")).display !== "none");
        check("M-4: after naming, mobile stays on list view (chat hidden)", listView);
        const ovf2 = await mob.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
        check("M-5: still no overflow after naming at 390×844", ovf2);
        await mob.waitForFunction(() => document.querySelector('#userList span[data-name]'), null, { timeout: 5000 });
        const rowFs = await mob.evaluate(() => parseFloat(getComputedStyle(document.querySelector('#userList span[data-name]')).fontSize));
        check("M-9: mobile user rows ≥16px font (fat tap targets)", rowFs >= 16, rowFs + "px");
        /* M-6: tap a user row → chat view + DM tab + usable input */
        await mob.waitForFunction(() => document.querySelector('#userList span[data-name="browser-alice"]'), null, { timeout: 5000 });
        await mob.evaluate(() => document.querySelector('#userList span[data-name="browser-alice"]').click());
        const chatView = await soft(() => mob.waitForFunction(() =>
            document.body.dataset.view === "chat" &&
            document.getElementById("browser-alice_tab") &&
            getComputedStyle(document.getElementById("chatList")).display === "none" &&
            DOM.chatInputArea.hidden === false &&
            getComputedStyle(DOM.chatInput).display !== "none" &&
            parseFloat(getComputedStyle(DOM.chatInput).fontSize) >= 16, null, { timeout: 5000 }));
        check("M-6: tapping a user row opens chat view + DM tab, input ≥16px", chatView);
        /* M-7: back button returns to the registry */
        await mob.click("#backToList");
        const backView = await mob.evaluate(() =>
            document.body.dataset.view === "list" && getComputedStyle(document.getElementById("chatText")).display === "none");
        check("M-7: back button returns to list view", backView);
        /* M-8: re-tapping an existing user's row re-enters chat view */
        await mob.evaluate(() => document.querySelector('#userList span[data-name="browser-alice"]').click());
        const reentry = await mob.evaluate(() => document.body.dataset.view === "chat");
        check("M-8: re-tapping an existing user re-enters chat view", reentry);
        await mob.close();

        /* task 25 / A-8c: the name cookie carries SameSite=Lax */
        const cookies = await alice.context().cookies();
        const nameCookie = cookies.find(c => c.name === "name");
        check("A-8c: name cookie SameSite=Lax", !!nameCookie && nameCookie.sameSite === "Lax",
            JSON.stringify(nameCookie && { sameSite: nameCookie.sameSite }));

        /* no uncaught page errors */
        check("no uncaught page errors", errors.alice.length === 0 && errors.bob.length === 0,
            "alice: " + JSON.stringify(errors.alice) + " bob: " + JSON.stringify(errors.bob));
    }
    finally {
        await browser.close();
        server.kill("SIGTERM");
    }

    const failed = results.filter(r => !r.ok);
    console.log("\n" + (results.length - failed.length) + "/" + results.length + " browser checks passed");
    process.exit(failed.length ? 1 : 0);
}

main().catch(e => { console.error(e); process.exit(1); });