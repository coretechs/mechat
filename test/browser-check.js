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

const { roomKeys, validP384PublicKey } = require("./harness");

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
        const t = setTimeout(() => {
            clearInterval(iv);
            server.kill("SIGTERM");
            rej(new Error("server start timeout: " + srvOut));
        }, 10000);
        const iv = setInterval(() => { if(srvOut.includes("Express server started")) { clearTimeout(t); clearInterval(iv); res(); } }, 50);
        server.once("exit", () => {
            if(!srvOut.includes("Express server started")) {
                clearTimeout(t);
                clearInterval(iv);
                rej(new Error("server exited during startup: " + srvOut));
            }
        });
    });

    const browser = await chromium.launch();
    const results = [];
    const check = (name, ok, detail) => { results.push({ name, ok, detail }); console.log((ok ? "PASS" : "FAIL") + " — " + name + (detail ? " (" + detail + ")" : "")); };
    
    const soft = async fn => { try { await fn(); return true; } catch { return false; } };

    try {
        const alice = await browser.newPage();
        const bob = await browser.newPage();
        const errors = { alice: [], bob: [] };
        alice.on("pageerror", e => errors.alice.push(String(e)));
        bob.on("pageerror", e => errors.bob.push(String(e)));

        await Promise.all([alice.goto(BASE), bob.goto(BASE)]);

        /* Stored material with the wrong shape is replaced by a valid P-384
           identity instead of being accepted as a public/private keypair. */
        await alice.evaluate(() => localStorage.setItem("mechat.keys.browser-alice", JSON.stringify({
            p: Array.from({ length: 32 }, (_, i) => i + 1),
            k: Array.from({ length: 32 }, (_, i) => 255 - i)
        })));

        /* A cached value that is not a full current public key requires an
           explicit trust decision before it can be replaced. */
        await bob.addInitScript(() => {
            if(!localStorage.getItem("mechat.fp")) localStorage.setItem("mechat.fp", JSON.stringify({ "browser-alice": "deadbeef" }));
        });

        /* name alice */
        await alice.evaluate(() => localStorage.setItem("mechat.fp", JSON.stringify({ "browser-bob": "0123456789abcdef".repeat(4) })));
        await alice.fill("#nameInput", "browser-alice");
        await alice.press("#nameInput", "Enter");
        await alice.waitForFunction(() => APP.name === "browser-alice" && APP.pubKey && APP.pubKey.length === 97, null, { timeout: 5000 });
        const validStoredIdentity = await alice.evaluate(() => {
            const stored = JSON.parse(localStorage.getItem("mechat.keys.browser-alice"));
            return stored && stored.p.length === 97 && stored.k.crv === "P-384" &&
                stored.k.kty === "EC" && typeof stored.k.d === "string";
        });
        check("stored identity is replaced and persisted as P-384 JWK", validStoredIdentity, "P-384 pubKey 97 bytes");

        /* name bob */
        await bob.evaluate(() => localStorage.setItem("mechat.fp", JSON.stringify({ "browser-alice": "deadbeef" })));
        await bob.fill("#nameInput", "browser-bob");
        await bob.press("#nameInput", "Enter");
        await bob.waitForFunction(() => APP.name === "browser-bob" && APP.pubKey && APP.pubKey.length === 97, null, { timeout: 5000 });
        check("bob: name set + E2E keys generated", true);

        /* default room opens automatically and is the selected tab */
        await alice.waitForFunction(() => APP.activeTab === "#general" && !!document.getElementById("#general_tab"), null, { timeout: 5000 });
        check("alice: #general selected by default on login", true);

        /* users list updates on both */
        await alice.waitForFunction(() => APP.users.some(u => u.name === "browser-bob") && APP.blockedPeers["browser-bob"] === true, null, { timeout: 5000 });
        check("alice sees bob in users list", true);

        
        {
            const sub = await browser.newPage();
            sub.on("pageerror", e => errors.alice.push("sub: " + String(e).split("\n")[0]));
            await sub.goto(BASE);
            await sub.fill("#nameInput", "ms");
            await sub.press("#nameInput", "Enter");
            await sub.waitForFunction(() => APP.name === "ms", null, { timeout: 5000 });
            await alice.waitForFunction(() => APP.users.some(u => u.name === "ms") && /^[0-9a-f]{64}$/.test(APP.secrets.ms || ""), null, { timeout: 5000 });
            await sub.waitForFunction(() => APP.users.some(u => u.name === "browser-alice") && /^[0-9a-f]{64}$/.test(APP.secrets["browser-alice"] || ""), null, { timeout: 5000 });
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
            check("/msg to a substring-name recipient delivers the exact body",
                !!(a3 && a3.has && !a3.corrupt), JSON.stringify(a3));
            await sub.close();
        }

        const verifiedPin = await alice.evaluate(async () => {
            const cache = JSON.parse(localStorage.getItem("mechat.fp") || "{}");
            const before = { blocked: !!APP.blockedPeers["browser-bob"], stored: cache["browser-bob"] };
            if(APP.blockedPeers["browser-bob"]) await trustPeerFingerprint("browser-bob");
            return JSON.stringify({ before, after: JSON.parse(localStorage.getItem("mechat.fp"))["browser-bob"], expected: byteArrToHex(APP.users.find(u => u.name === "browser-bob").pubKey) });
        });
        const pinState = JSON.parse(verifiedPin);
        check("cached non-current pin requires trust and stores full public key",
            pinState.before.blocked && pinState.before.stored === "0123456789abcdef".repeat(4) && pinState.after === pinState.expected && pinState.after.length === 194, verifiedPin);

        await alice.reload();
        await alice.waitForFunction(() => APP.users.some(u => u.name === "browser-bob") && /^[0-9a-f]{64}$/.test(APP.secrets["browser-bob"] || "") && !APP.blockedPeers["browser-bob"], null, { timeout: 8000 });
        check("full P-384 pin persists without repeated trust after reload", true);

        await bob.waitForFunction(() => APP.users.some(u => u.name === "browser-alice") && APP.blockedPeers["browser-alice"] === true, null, { timeout: 5000 });
        await bob.evaluate(() => trustPeerFingerprint("browser-alice"));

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
        check("sent DM + receipt checkmark persist across tab switch",
            b1v.text && b1v.check && b1v.count === 1, b1);

        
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
        check("duplicate receipts replace the cache entry, never append",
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

        
        await alice.fill("#chatInput", "/join aroom");
        await alice.press("#chatInput", "Enter");
        await alice.waitForFunction(() => APP.rooms.length === 3 && APP.rooms.some(r => r && r.room === "#aroom"), null, { timeout: 5000 });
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

        /* tabs: selecting an inactive neighbour must work and its hidden
           close affordance must not swallow the tap; only active/hovered
           tabs expose a live close target */
        const tabState = await alice.evaluate(() => {
            const tabs = [...DOM.tabs.children];
            const inactive = tabs.find(t => !t.classList.contains("active") && t.querySelector(".tabX"));
            const active = tabs.find(t => t.classList.contains("active") && t.querySelector(".tabX"));
            return JSON.stringify({
                generalTab: !!document.getElementById("#general_tab"),
                generalKey: APP.roomKeys["#general"] !== undefined,
                inactiveX: inactive ? getComputedStyle(inactive.querySelector(".tabX")).pointerEvents : null,
                activeX: active ? getComputedStyle(active.querySelector(".tabX")).pointerEvents : null,
                count: tabs.length
            });
        });
        const ts = JSON.parse(tabState);
        const beforeSelect = ts.count;
        await alice.click('[id="#browserroom_tab"]');
        const afterSelect = await alice.evaluate(() => JSON.stringify({
            active: APP.activeTab,
            count: DOM.tabs.children.length,
            generalX: getComputedStyle(document.querySelector('[id="#general_tab"] .tabX')).pointerEvents
        }));
        const as = JSON.parse(afterSelect);
        check("#general auto-joined on login with a tab; adjacent tab selection safe",
            ts.generalTab && ts.generalKey && ts.inactiveX === "none" && ts.activeX === "auto" &&
            as.active === "#browserroom" && as.count === beforeSelect && as.generalX === "none",
            tabState + " -> " + afterSelect);
        await alice.evaluate(() => selectTab("#aroom"));

        await bob.fill("#chatInput", "room-msg-from-bob");
        await bob.press("#chatInput", "Enter");
        await alice.waitForFunction(() => {
            selectTab("#browserroom");
            return document.getElementById("messages").textContent.includes("room-msg-from-bob");
        }, null, { timeout: 5000 });
        check("alice receives room message", true);

        
        const openRoom = roomKeys("", "0".repeat(32));
        const stored = await (await fetch(BASE + "/messages/browserroom", { headers: { "X-Mechat-Room-Verifier": openRoom.verifier } })).json();
        const lastMsg = stored.messages[stored.messages.length - 1];
        check("room message wire format: messageid, no id",
            lastMsg.messageid !== undefined && lastMsg.id === undefined,
            JSON.stringify({ messageid: lastMsg.messageid, id: lastMsg.id }));

        
        const a1 = await alice.evaluate(() => ({
            verifier: APP.roomVerifiers["#browserroom"],
            encKey: APP.roomKeys["#browserroom"],
            open: (APP.rooms.find(r => r && r.room === "#browserroom") || {}).hash
        }));
        check("open-room wire verifier = constant, enc key differs, flag open",
            a1.verifier === openRoom.verifier && a1.encKey === openRoom.encKey &&
            a1.encKey !== a1.verifier && a1.open === false,
            JSON.stringify(a1));

        
        check("room message has no receipt on receiver",
            await alice.evaluate((id) => {
                const pane = document.getElementById("messages");
                return pane.textContent.includes("room-msg-from-bob") && !document.getElementById(id);
            }, lastMsg.messageid));

        
        await alice.evaluate(async () => {
            
            const messageId = await sha256Hex("history-msg-1");
            const ts = getFormattedUTCTimestamp();
            APP.socket.emit("message", {
                type: 2,
                message: await encryptMessage("history-room-msg", messageId, APP.roomKeys["#browserroom"], "#browserroom", 2, { sender: APP.name, ts: ts }),
                messageid: messageId,
                recipient: "#browserroom",
                ts: ts
            });
        });
        const carol = await browser.newPage();
        carol.on("pageerror", e => errors.bob.push("carol: " + String(e).split("\n")[0]));
        await carol.goto(BASE);
        await carol.fill("#nameInput", "browser-carol");
        await carol.press("#nameInput", "Enter");
        await carol.waitForFunction(() => typeof APP !== "undefined" && APP.name === "browser-carol" && APP.keys && APP.keys.p.length === 97, null, { timeout: 5000 });
        await carol.fill("#chatInput", "/join browserroom");
        await carol.press("#chatInput", "Enter");
        await carol.waitForFunction(() => document.getElementById("messages").textContent.includes("history-room-msg"), null, { timeout: 5000 });
        check("history: room message decrypts from join history", true);

        

        
        const dmPayload = "<img src=x onerror=window.__markup=1>";
        await alice.fill("#chatInput", "/msg browser-bob " + dmPayload);
        await alice.press("#chatInput", "Enter");
        const dmText = await soft(async () => {
            await bob.evaluate(() => selectTab("browser-alice"));
            await bob.waitForFunction(() => document.getElementById("messages").textContent.includes("<img src=x"), null, { timeout: 5000 });
        });
        await new Promise(r => setTimeout(r, 300)); /* let a fired onerror land */
        const markupDm = await bob.evaluate(payload => {
            const pane = document.getElementById("messages");
            return JSON.stringify({
                asText: pane.textContent.includes(payload),
                elements: pane.querySelectorAll("img").length,
                fired: !!window.__markup
            });
        }, dmPayload);
        const xd = JSON.parse(markupDm);
        check("DM markup payload renders as text", dmText && xd.asText && xd.elements === 0 && !xd.fired, markupDm);

        
        await alice.evaluate(() => selectTab("#browserroom"));
        await alice.fill("#chatInput", dmPayload);
        await alice.press("#chatInput", "Enter");
        const roomText = await soft(() => alice.waitForFunction(() => document.getElementById("messages").textContent.includes("<img src=x"), null, { timeout: 5000 }));
        await new Promise(r => setTimeout(r, 300));
        const markupRoom = await alice.evaluate(payload => {
            const pane = document.getElementById("messages");
            return JSON.stringify({
                asText: pane.textContent.includes(payload),
                elements: pane.querySelectorAll("img").length,
                fired: !!window.__roommarkup
            });
        }, dmPayload);
        const xr = JSON.parse(markupRoom);
        check("room markup payload renders as text", roomText && xr.asText && xr.elements === 0 && !xr.fired, markupRoom);

        
        const tabMarkup = await alice.evaluate(() => {
            const name = "<svg onload=window.__tabmarkup=1>";
            createTab(name, 2, false);
            const t = document.getElementById(name + "_tab");
            const label = t && t.firstElementChild;
            const out = JSON.stringify({
                exists: !!t,
                text: label ? label.textContent : null,
                elements: label ? label.childElementCount : -1,
                fired: !!window.__tabmarkup
            });
            closeTab(name, false);
            return out;
        });
        const xt = JSON.parse(tabMarkup);
        check("crafted tab name renders as text", xt.exists && xt.elements === 0 && !xt.fired && xt.text === "<svg onload=window.__tabmarkup=1>", tabMarkup);

        
        {
            const { createHash } = require("node:crypto");
            const raw = require("socket.io-client")(BASE, { reconnection: false, transport: "websocket" });
            const rawResult = await new Promise((resolve, reject) => {
                const t = setTimeout(() => reject(new Error("raw socket timeout")), 5000);
                raw.on("init", () => {
                    raw.emit("set name", "charset-peerClient", () => {
                        raw.emit("join room", "#<svg onload=x>",
                            createHash("sha256").update("").digest("hex"),
                            result => { clearTimeout(t); resolve(result); });
                    });
                });
            });
            check("raw-socket markup room name rejected server-side",
                rawResult && rawResult.success === false && /room name can only contain/.test(rawResult.message.message),
                rawResult && rawResult.message.message);
            raw.close();
        }

        
        await alice.fill("#chatInput", "/join");
        await alice.press("#chatInput", "Enter");
        const b23a = await soft(() => alice.waitForFunction(() => document.getElementById("messages").textContent.includes("invalid command or missing parameter"), null, { timeout: 5000 }));
        await alice.fill("#chatInput", "/msg");
        await alice.press("#chatInput", "Enter");
        await new Promise(r => setTimeout(r, 300));
        const msgCount = await alice.evaluate(() =>
            document.getElementById("messages").textContent.split("invalid command or missing parameter").length - 1);
        check("/join and /msg with no argument show the error", b23a && msgCount >= 2, "occurrences: " + msgCount);

        
        await alice.fill("#chatInput", "/join " + "#a".repeat(25));
        await alice.press("#chatInput", "Enter");
        const a2seen = await soft(() => alice.waitForFunction(
            () => /longer than (\d+|NaN) characters/.test(document.getElementById("messages").textContent), null, { timeout: 5000 }));
        const a2raw = a2seen ? await alice.evaluate(() => {
            const t = document.getElementById("messages").textContent;
            return JSON.stringify({ ok: t.includes("longer than 20 characters"), nan: t.includes("NaN characters") });
        }) : null;
        const a2v = a2raw && JSON.parse(a2raw);
        check("over-length /join error names the limit, not NaN",
            !!(a2v && a2v.ok && !a2v.nan), a2raw);

        

        
        {
            const { createHash } = require("node:crypto");
            const users = await alice.evaluate(() => APP.users.map(u => ({ name: u.name, pubKey: u.pubKey })));
            const expected = users.map(u => createHash("sha256").update(Buffer.from(u.pubKey)).digest("hex").slice(0, 32)).sort();
            const rendered = await alice.evaluate(() =>
                [...DOM.userList.querySelectorAll(".fingerprint")].map(e => e.textContent).sort());
            check("user rows render node-computed fingerprints",
                rendered.length === users.length && JSON.stringify(rendered) === JSON.stringify(expected),
                JSON.stringify({ expected, rendered }));
        }

        
        {
            await bob.waitForFunction(() => APP.users.some(u => u.name === "browser-alice") && /^[0-9a-f]{64}$/.test(APP.secrets["browser-alice"] || ""), null, { timeout: 5000 });
            const bobFpBefore = await bob.evaluate(async () => {
                if(APP.blockedPeers["browser-alice"]) await trustPeerFingerprint("browser-alice");
                return (await sha256Hex(APP.pubKey)).slice(0, 32);
            });
            await bob.reload();
            await bob.waitForFunction(() => typeof APP !== "undefined" && APP.name === "browser-bob" && APP.pubKey && APP.pubKey.length === 97, null, { timeout: 8000 });
            const bobFpAfter = await bob.evaluate(async () => (await sha256Hex(APP.pubKey)).slice(0, 32));
            const aliceSees = await alice.evaluate(fp => {
                const row = [...DOM.userList.querySelectorAll(".fingerprint")].find(e => e.parentElement.dataset.name === "browser-bob");
                return row ? row.textContent : null;
            }, bobFpBefore);
            check("fingerprint stable across reload (bob) and visible to alice",
                bobFpBefore === bobFpAfter && aliceSees === bobFpBefore,
                JSON.stringify({ bobFpBefore, bobFpAfter, aliceSees }));
        }

        
        {
            await alice.evaluate(() => {
                const cache = JSON.parse(localStorage.getItem("mechat.fp") || "{}");
                cache["browser-bob"] = "00".repeat(97);
                localStorage.setItem("mechat.fp", JSON.stringify(cache));
            });
            await alice.reload();
            await alice.waitForFunction(() => typeof APP !== "undefined" && APP.name === "browser-alice", null, { timeout: 8000 });
            const warned = await soft(() => alice.waitForFunction(
                () => document.getElementById("messages").textContent.includes("identity "), null, { timeout: 5000 }));
            await new Promise(r => setTimeout(r, 200));
            const fpCheck = await alice.evaluate(() => JSON.stringify({
                pane: document.getElementById("messages").textContent + (APP.messages.server || []).map(m => m.html).join(""),
                cache: JSON.parse(localStorage.getItem("mechat.fp") || "{}")["browser-bob"],
                real: byteArrToHex(APP.users.find(u => u.name === "browser-bob").pubKey),
                blocked: !!APP.blockedPeers["browser-bob"]
            }));
            const oldDisplayFp = await alice.evaluate(() => fingerprint(Array(97).fill(0)));
            const tf = JSON.parse(fpCheck);
            check("changed public key blocks messaging and retains cached pin",
                warned && tf.pane.includes("identity changed") && tf.pane.includes(oldDisplayFp) &&
                tf.cache === "00".repeat(97) && tf.blocked && tf.real !== "00".repeat(97),
                "warned=" + warned + " cache=" + tf.cache + " real=" + tf.real + " blocked=" + tf.blocked);
            const trusted = await alice.evaluate(async () => {
                const ok = await trustPeerFingerprint("browser-bob");
                return JSON.stringify({
                    ok, blocked: !!APP.blockedPeers["browser-bob"],
                    cache: JSON.parse(localStorage.getItem("mechat.fp") || "{}")["browser-bob"],
                    real: byteArrToHex(APP.users.find(u => u.name === "browser-bob").pubKey)
                });
            });
            const tt = JSON.parse(trusted);
            check("explicit trust updates pin and unblocks peer",
                tt.ok && !tt.blocked && tt.cache === tt.real, trusted);
        }

        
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
            check("logout clears identity and restores the name prompt",
                loggedOut && idn && !idn.cookie && !idn.keys && !idn.fp && idn.promptVisible,
                identity || "logout click failed");
        }

        
        {
            const flow = await soft(async () => {
                await alice.fill("#nameInput", "browser-alice");
                await alice.press("#nameInput", "Enter");
                await alice.waitForFunction(() => APP.name === "browser-alice" && APP.pubKey && APP.pubKey.length === 97, null, { timeout: 8000 });
            });
            const aliceFp = await alice.evaluate(() => fingerprint(APP.pubKey));
            let reloginDetail = "";
            const relogin = flow && await soft(async () => {
                await bob.waitForFunction(() => {
                    const u = APP.users.find(x => x.name === "browser-alice");
                    return u && APP.blockedPeers["browser-alice"] === true &&
                        byteArrToHex(u.pubKey) !== JSON.parse(localStorage.getItem("mechat.fp"))["browser-alice"];
                }, null, { timeout: 5000 });
                await bob.evaluate(async () => await trustPeerFingerprint("browser-alice"));
                /* Logout creates a fresh identity; Bob must verify the new
                   full public key before accepting direct messages. */
                const blocked = await bob.evaluate(() => !!APP.blockedPeers["browser-alice"]);
                if(blocked) {
                    const trusted = await bob.evaluate(async () => await trustPeerFingerprint("browser-alice"));
                    if(!trusted) throw new Error("trustPeerFingerprint failed");
                }
                await bob.waitForFunction(() => !!APP.secrets["browser-alice"], null, { timeout: 5000 });
                await alice.waitForFunction(() => APP.users.some(u => u.name === "browser-bob") && APP.secrets["browser-bob"], null, { timeout: 5000 });
                await alice.fill("#chatInput", "/msg browser-bob relogin-hello");
                await alice.press("#chatInput", "Enter");
                await bob.evaluate(() => selectTab("browser-alice"));
                try {
                    await bob.waitForFunction(() => document.getElementById("messages").textContent.includes("relogin-hello"), null, { timeout: 5000 });
                }
                catch(e) {
                    const a = await alice.evaluate(() => JSON.stringify({ blocked: APP.blockedPeers, secrets: Object.keys(APP.secrets), pane: document.getElementById("messages").textContent.slice(-200) }));
                    const b = await bob.evaluate(() => JSON.stringify({ blocked: APP.blockedPeers, secrets: Object.keys(APP.secrets), pane: document.getElementById("messages").textContent.slice(-200), fp: JSON.parse(localStorage.getItem("mechat.fp") || "{}") }));
                    reloginDetail = "blockedOnBob=" + blocked + " alice=" + a + " bob=" + b;
                    throw e;
                }
            });
            const spurious = await alice.evaluate(() =>
                document.getElementById("messages").textContent.includes("identity "));
            check("re-login with new keys requires explicit trust, then messages flow",
                !!relogin && !spurious,
                "flow=" + flow + " delivered=" + relogin + " spuriousWarning=" + spurious + " " + reloginDetail);
        }

        
        const nodeCryptoMirror = {
            hkdf (secret, info) {
                const crypto = require("node:crypto");
                const prk = crypto.createHmac("sha256", "").update(Buffer.from(secret, "utf8")).digest();
                return crypto.createHmac("sha256", prk).update(Buffer.concat([Buffer.from(info, "utf8"), Buffer.from([1])])).digest("hex");
            },
            decrypt (ctHex, messageId, secret, recipient, type, sender, ts) {
                const crypto = require("node:crypto");
                const ct = Buffer.from(ctHex, "hex");
                const body = ct.subarray(0, ct.length - 32);
                const mac = ct.subarray(ct.length - 32);
                const encKey = this.hkdf(secret, "mechat-msg-enc-v3");
                const macKey = this.hkdf(secret, "mechat-msg-mac-v3");
                const ctx = "mechat-msg-v3|" + recipient + "|" + type + "|" + messageId + "|" + (sender || "") + "|" + (ts || "") + "|";
                const expect = crypto.createHmac("sha256", Buffer.from(macKey, "utf8"))
                    .update(ctx + body.toString("hex")).digest();
                if(!expect.equals(mac)) throw new Error("node reference: MAC mismatch");
                let pad = "", counter = 0;
                while(Buffer.from(pad, "hex").length < body.length) {
                    pad += crypto.createHash("sha256").update(messageId + counter + encKey, "utf8").digest("hex");
                    counter++;
                }
                const padBytes = Buffer.from(pad, "hex");
                const plain = Buffer.alloc(body.length);
                for(let i = 0; i < body.length; i++) plain[i] = body[i] ^ padBytes[i];
                const len = (plain[0] << 8) | plain[1];
                return plain.subarray(2, 2 + len).toString("utf8");
            }
        };
        const macOk = (ctHex, messageId, secret, recipient, type, sender, ts) => {
            try { nodeCryptoMirror.decrypt(ctHex, messageId, secret, recipient, type, sender, ts); return true; }
            catch { return false; }
        };
        const ioClient = require("socket.io-client");

        
        {
            const hk = await alice.evaluate(async () => {
                const peer = APP.users.find(u => u.name === "browser-bob");
                const priv = await importPrivateKey(APP.keys.k);
                const pub = await importPublicKey(peer.pubKey);
                const raw = await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, priv, 384);
                const bare = await sha256Hex(new Uint8Array(raw));
                return JSON.stringify({ bare: bare === APP.secrets["browser-bob"], len: (APP.secrets["browser-bob"] || "").length, rawBytes: raw.byteLength });
            });
            const hkv = JSON.parse(hk);
            check("DM secret is HKDF output, not bare sha256(Z)", hkv.len === 64 && !hkv.bare && hkv.rawBytes === 48, hk);
        }

        
        {
            const rt = await alice.evaluate(async () => {
                const id = "rt-1", secret = "ab".repeat(32);
                const roundtrip = async m => decryptMessage(await encryptMessage(m, id, secret, "rt-target", 1), id, secret, "rt-target", 1);
                return JSON.stringify(await Promise.all([
                    roundtrip("hello  wire"),
                    roundtrip("  spaced  "),
                    roundtrip("   "),
                    roundtrip("héllo → ✓")
                ]));
            });
            const rtv = JSON.parse(rt);
            check("cipher round-trip exact (spaces, unicode)",
                rtv[0] === "hello  wire" && rtv[1] === "  spaced  " && rtv[2] === "   " && rtv[3] === "héllo → ✓", rt);
        }

        
        for(const page of [alice, bob]) {
            await page.evaluate(async () => {
                const orig = APP.socket.emit.bind(APP.socket);
                window.__sent = [];
                APP.socket.emit = function (ev) {
                    if(ev === "message" && arguments[1] && typeof arguments[1] === "object") window.__sent.push(JSON.parse(JSON.stringify(arguments[1])));
                    return orig.apply(APP.socket, arguments);
                };
            });
        }

        
        {
            const peerClient = ioClient(BASE, { reconnection: false });
            const peerMsg = new Promise(resolve => peerClient.on("message", m => {
                if(m.type === 1 && m.recipient === "wire-peer") resolve(m);
            }));
            await new Promise((res, rej) => {
                const t = setTimeout(() => rej(new Error("peerClient init timeout")), 5000);
                peerClient.on("init", () => { clearTimeout(t); res(); });
            });
            await new Promise(res => peerClient.emit("set name", "wire-peer", res));
            
            await new Promise(res => peerClient.emit("set pubkey", validP384PublicKey(), res));
            await alice.waitForFunction(() => APP.users.some(u => u.name === "wire-peer"), null, { timeout: 5000 });

            await alice.fill("#chatInput", "/msg wire-peer hello  wire");
            await alice.press("#chatInput", "Enter");
            const env = await Promise.race([peerMsg, new Promise(r => setTimeout(() => r(null), 5000))]);
            const ok = await soft(async () => {
                if(!env) throw new Error("no wire envelope");
                const secret = await alice.evaluate(() => APP.secrets["wire-peer"]);
                const hexOk = /^[0-9a-f]+$/.test(env.message) && env.messageid;
                const text = nodeCryptoMirror.decrypt(env.message, env.messageid, secret, "wire-peer", 1, env.sender, env.ts);
                const bindR = macOk(env.message, env.messageid, secret, "browser-bob", 1, env.sender, env.ts);
                const bindT = macOk(env.message, env.messageid, secret, "wire-peer", 2, env.sender, env.ts);
                const bindS = macOk(env.message, env.messageid, secret, "wire-peer", 1, "mallory", env.ts);
                const bindTs = macOk(env.message, env.messageid, secret, "wire-peer", 1, env.sender, "01-Jan-1999 00:00:00 UTC");
                check("DM wire envelope decrypts under independent Node reference (exact text)",
                    hexOk && text === "hello  wire",
                    JSON.stringify({ hexOk, text }));
                check("context binding — wrong recipient/type/sender/timestamp fail the MAC",
                    !bindR && !bindT && !bindS && !bindTs, JSON.stringify({ wrongRecipientPasses: bindR, wrongTypePasses: bindT, wrongSenderPasses: bindS, wrongTsPasses: bindTs }));
            });
            peerClient.close();
            if(!ok) check("DM wire peerClient delivered", false, "peerClient or envelope failed");
        }

        
        {
            const saltHex = "ab".repeat(16);
            const clientVec = await alice.evaluate(async s => typeof pbkdf2Sha256Async === "function" ? await pbkdf2Sha256Async("P@ssw0rd!", s) : null, saltHex);
            const nodeVec = pbkdf2Sync("P@ssw0rd!", Buffer.from(saltHex, "hex"), 600000, 32, "sha256").toString("hex");
            check("pbkdf2Sha256 matches node pbkdf2Sync (600k)", clientVec === nodeVec && !!clientVec,
                "client=" + clientVec + " node=" + nodeVec);
        }

        
        {
            await alice.fill("#chatInput", "/join pwroom P@ssw0rd!");
            await alice.press("#chatInput", "Enter");
            const joined = await soft(() => alice.waitForFunction(() => APP.rooms.some(r => r && r.room === "#pwroom"), null, { timeout: 5000 }));
            let n1ok = false, n1detail = "join failed";
            if(!joined) {
                const dbg = await alice.evaluate(() => JSON.stringify({ rooms: APP.rooms.map(r => r && r.room), pane: document.getElementById("messages").textContent.slice(-300) }));
                console.log("join debug:", dbg);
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
                        try { nodeCryptoMirror.decrypt(env.message, env.messageid, derived.verifier, "#pwroom", 2, "browser-alice", env.ts); verifierDecrypts = true; } catch(e) {}
                        try {
                            const text = nodeCryptoMirror.decrypt(env.message, env.messageid, derived.encKey, "#pwroom", 2, "browser-alice", env.ts);
                            n1ok = text === "secret-room-msg" && env.hash === undefined && !verifierDecrypts;
                            n1detail = "salt=" + salt + " text=" + text + " wireHashAbsent:" + (env.hash === undefined) + " verifierDecrypts:" + verifierDecrypts;
                        }
                        catch(e) { n1detail = e.message + " salt=" + salt; }
                    }
                }
                else n1detail = "no envelope captured";
            }
            check("room ct decrypts under HKDF enc key only, wire hash is verifier (node verifies)", n1ok, n1detail);
        }

        
        {
            await carol.fill("#chatInput", "/join pwroom P@ssw0rd!");
            await carol.press("#chatInput", "Enter");
            const okc = await soft(() => carol.waitForFunction(
                () => document.getElementById("messages").textContent.includes("secret-room-msg"), null, { timeout: 8000 }));
            check("password-room history decrypts for a fresh joiner", okc, "carol joined #pwroom");
        }

        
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
            check("/me is ciphertext on the wire and renders for a peer",
                !!mw && mw.hex && !mw.hasPlaintext && mw.mid && mw.recipient === "#browserroom" && meRender,
                (meWire || "no type-3 envelope") + " render=" + meRender);
        }

        
        {
            await alice.evaluate(() => selectTab("browser-bob"));
            await alice.fill("#chatInput", "é".repeat(20000));
            await alice.press("#chatInput", "Enter");
            const byteCap = await soft(() => alice.waitForFunction(
                () => document.getElementById("messages").textContent.includes("16384 bytes"), null, { timeout: 5000 }));
            check("multibyte overflow gets the client byte-cap error", byteCap, "byte cap message");
        }

        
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

            
            const iconState = await alice.evaluate(() => JSON.stringify({
                bob: !!document.querySelector('span[data-name="browser-bob"] .fileSend'),
                mine: !!document.querySelector('span[data-name="' + APP.name + '"] .fileSend')
            }));
            const ics = JSON.parse(iconState);
            check("registry rows render the send icon (peers yes, self no)", ics.bob && !ics.mine, iconState);

            
            const noteContent = Buffer.from("uplink note ✨ — transfer\n".repeat(10));
            const notePath = TMP + "/file-note-src.txt";
            fsx.writeFileSync(notePath, noteContent);

            const [fc] = await Promise.all([
                alice.waitForEvent("filechooser"),
                alice.click('span[data-name="browser-bob"] .fileSend')
            ]);
            await fc.setFiles(notePath);

            const f1ready = await soft(() => bob.waitForFunction(
                new Function("return (" + readyFor("browser-alice") + ") && (" + readyFor("browser-alice") + ").classList.contains('fileIndReady')"),
                null, { timeout: 10000 }));
            check("filechooser send → receiver indicator turns ready", f1ready);

            if(f1ready) {
                const [dl] = await Promise.all([
                    bob.waitForEvent("download"),
                    bob.evaluate(src => {
                        const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-alice");
                        row.parentNode.querySelector(".fileIndReady").click();
                    })
                ]);
                const dlPath = TMP + "/file-note-dl.txt";
                await dl.saveAs(dlPath);
                const same = fsx.readFileSync(dlPath).equals(noteContent);
                check("download is byte-identical, filename preserved",
                    same && dl.suggestedFilename() === "file-note-src.txt",
                    "bytes=" + same + " name=" + dl.suggestedFilename());
            }
            else check("download is byte-identical, filename preserved", false, "indicator never turned ready");

            
            /* >4MiB = >64 chunks: exercises the paced egress path that used
               to hit the server's burst limit and stall mid-transfer */
            const bigContent = require("node:crypto").randomBytes(5 * 1024 * 1024);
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
                null, { timeout: 30000 }));
            check("5MB / 80-chunk multi-chunk transfer completes", f2ready);

            if(f2ready) {
                const [dl] = await Promise.all([
                    bob.waitForEvent("download"),
                    bob.evaluate(() => {
                        const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-alice");
                        row.parentNode.querySelector(".fileIndReady").click();
                    })
                ]);
                const dlPath = TMP + "/file-big-dl.bin";
                await dl.saveAs(dlPath);
                const same = h256("sha256").update(fsx.readFileSync(dlPath)).digest("hex") === bigHash;
                check("5MB download hashes identical (node-computed)",
                    same && dl.suggestedFilename() === "quarterly report ✨.bin",
                    "sha256 match=" + same + " name=" + dl.suggestedFilename());
            }
            else check("5MB download hashes identical (node-computed)", false, "never turned ready");

            
            const rxBefore = await bob.evaluate(() => Object.keys(FILES.rx).length);
            await bob.evaluate(() => {
                window.__corruptOnce = true;
                const original = filesOnChunk;
                APP.socket.removeAllListeners("file:chunk");
                APP.socket.on("file:chunk", function (f) {
                    if(window.__corruptOnce) {
                        window.__corruptOnce = false;
                        f.ct = f.ct.slice(0, 20) + (f.ct[20] === "a" ? "b" : "a") + f.ct.slice(21);
                    }
                    filesRxEnqueue(f.id, () => original(f));
                });
            });
            const corruptContent = Buffer.from("corrupt-me ✨\n".repeat(50));
            await alice.evaluate(b64 => {
                const bin = atob(b64), bytes = new Uint8Array(bin.length);
                for(let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                filesSend("browser-bob", new File([bytes], "corrupt.bin"));
            }, corruptContent.toString("base64"));

            const f3 = await soft(() => bob.waitForFunction(
                () => document.getElementById("messages").textContent.includes("failed authentication"), null, { timeout: 10000 }));
            await new Promise(r => setTimeout(r, 400));
            const rxAfter = await bob.evaluate(() => Object.keys(FILES.rx).length);
            /* rxBefore is captured pre-send: the corrupted transfer adds one
               entry and the abort removes it — net zero, no orphan left */
            check("corrupted chunk fails MAC, transfer aborts", f3 && rxAfter === rxBefore,
                "authFail=" + f3 + " rxBefore=" + rxBefore + " rxAfter=" + rxAfter);

            
            await alice.evaluate(b64 => {
                const bin = atob(b64), bytes = new Uint8Array(bin.length);
                for(let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                filesSend("browser-bob", new File([bytes], "corrupt.bin"));
            }, corruptContent.toString("base64"));
            const f4 = await soft(() => bob.waitForFunction(
                () => {
                    const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-alice");
                    const ind = row && row.parentNode.querySelector(".fileIndReady");
                    return ind && ind.title.includes("corrupt.bin");
                }, null, { timeout: 10000 }));
            check("resend after abort completes (clean recovery)", f4);

            
            await alice.evaluate(() => filesSend("browser-bob", {
                size: FILES.MAX + 1, name: "huge.bin",
                slice: () => ({ arrayBuffer: () => Promise.resolve(new ArrayBuffer(0)) })
            }));
            const f5 = await soft(() => alice.waitForFunction(
                () => document.getElementById("messages").textContent.includes("can not be larger than 134217728"), null, { timeout: 5000 }));
            check(">128MiB file gets the local cap error", f5, "cap message seen");

            
            const cancelContent = require("node:crypto").randomBytes(20 * 1024 * 1024);
            const sendCancelMe = () => alice.evaluate(b64 => {
                const bin = atob(b64), bytes = new Uint8Array(bin.length);
                for(let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                filesSend("browser-bob", new File([bytes], "cancel-me.bin"));
            }, cancelContent.toString("base64"));
            const rxBefore6 = await bob.evaluate(() => Object.keys(FILES.rx).length);
            await sendCancelMe();
            const f6 = await soft(async () => {
                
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
            check("sender cancel kills tx locally and rx at the peer",
                f6 && rxAfter6 === rxBefore6 && noReady6,
                "clicked=" + f6 + " rx " + rxBefore6 + "→" + rxAfter6 + " staleIndicator=" + !noReady6);

            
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
            check("receiver cancel kills rx locally and tx at the sender", f7 && f7b,
                "bobClicked=" + f7 + " aliceAborted=" + f7b);

            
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
                const dlPath = TMP + "/file-cleanup-dl.bin";
                await dl.saveAs(dlPath);
                f8bytes = fsx.readFileSync(dlPath).equals(note2);
                f8clean = await bob.evaluate(() => {
                    const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-alice");
                    const ind = row && row.parentNode.querySelector(".fileIndRx");
                    return !ind && !Object.keys(FILES.rx).some(k => FILES.rx[k].name === "cleanup.bin");
                });
            }
            check("download click cleans indicator + rx entry, bytes intact",
                f8ready && f8clean && f8bytes, "ready=" + f8ready + " clean=" + f8clean + " bytes=" + f8bytes);

            /* transient socket drop mid-upload: client must pause, re-auth,
               resume from the first unacked chunk, and never emit choose-name
               errors while the replacement socket is anonymous */
            await alice.evaluate(nChunks => {
                const size = nChunks * FILES.CHUNK;
                const slowFile = {
                    name: "reconnect.bin",
                    size: size,
                    slice: function (start, end) {
                        return {
                            arrayBuffer: function () {
                                return new Promise(function (resolve) {
                                    setTimeout(function () { resolve(new Uint8Array(end - start).buffer); }, 8);
                                });
                            }
                        };
                    }
                };
                filesSend("browser-bob", slowFile);
            }, 96);
            const sawProgress = await soft(() => alice.waitForFunction(
                () => Object.keys(FILES.tx).some(k => FILES.tx[k].name === "reconnect.bin" && FILES.tx[k].seq >= 4),
                null, { timeout: 5000 }));
            await alice.evaluate(() => { APP.socket.io.engine.close(); });
            const reauthed = await soft(() => alice.waitForFunction(
                () => APP.ready && APP.socket.connected && APP.name === "browser-alice", null, { timeout: 10000 }));
            const f9ready = await soft(() => bob.waitForFunction(() => {
                const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-alice");
                const ind = row && row.parentNode.querySelector(".fileIndReady");
                return ind && ind.title.includes("reconnect.bin");
            }, null, { timeout: 30000 }));
            let f9bytes = false;
            if(f9ready) {
                const [dl] = await Promise.all([
                    bob.waitForEvent("download"),
                    bob.evaluate(() => {
                        const row = [...DOM.userList.querySelectorAll("span[data-name]")].find(s => s.dataset.name === "browser-alice");
                        row.parentNode.querySelector(".fileIndReady").click();
                    })
                ]);
                const dlPath = TMP + "/file-reconnect-dl.bin";
                await dl.saveAs(dlPath);
                f9bytes = fsx.statSync(dlPath).size === 96 * 65536;
            }
            const f9spam = await alice.evaluate(() => {
                let n = 0;
                Object.keys(APP.messages).forEach(function (k) {
                    (APP.messages[k] || []).forEach(function (m) {
                        if(typeof m.html === "string" && m.html.includes("choose a name")) n++;
                    });
                });
                return n;
            });
            check("socket drop mid-upload resumes with no choose-name spam",
                sawProgress && reauthed && f9ready && f9bytes && f9spam === 0,
                "progress=" + sawProgress + " reauth=" + reauthed + " ready=" + f9ready +
                " bytes=" + f9bytes + " chooseNameMsgs=" + f9spam);
        }

        
        const deskNav = await alice.evaluate(() => getComputedStyle(document.getElementById("mobileNav")).display);
        check("desktop hides the mobile contacts/messages toggle", deskNav === "none", deskNav);

        
        const mob = await browser.newPage();
        mob.on("pageerror", e => errors.alice.push("mob: " + String(e)));
        await mob.setViewportSize({ width: 390, height: 844 });
        await mob.goto(BASE);
        const vp = await mob.evaluate(() => document.querySelector('meta[name="viewport"]').content);
        check("viewport meta no longer locks zoom", !/user-scalable|maximum-scale/.test(vp), vp);
        const ovf = await mob.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
        check("no horizontal overflow at 390×844", ovf);
        const nameFs = await mob.evaluate(() => parseFloat(getComputedStyle(DOM.nameInput).fontSize));
        check("mobile nameInput font ≥16px (no focus-zoom needed)", nameFs >= 16, nameFs + "px");
        await mob.fill("#nameInput", "mobile-guy");
        await mob.press("#nameInput", "Enter");
        await mob.waitForFunction(() => APP.name === "mobile-guy" && APP.activeTab === "#general", null, { timeout: 5000 });
        const defaultView = await mob.evaluate(() =>
            document.body.dataset.view === "chat" &&
            APP.activeTab === "#general" &&
            !!document.getElementById("#general_tab") &&
            getComputedStyle(document.getElementById("chatText")).display !== "none" &&
            getComputedStyle(document.getElementById("chatList")).display === "none" &&
            getComputedStyle(document.getElementById("mobileNav")).display !== "none" &&
            document.getElementById("mobileMessagesBtn").classList.contains("active"));
        check("after naming, mobile drops into #general chat view", defaultView);
        const ovf2 = await mob.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
        check("still no overflow after naming at 390×844", ovf2);
        await mob.waitForFunction(() => document.querySelector('#userList span[data-name]'), null, { timeout: 5000 });
        const rowFs = await mob.evaluate(() => parseFloat(getComputedStyle(document.querySelector('#userList span[data-name]')).fontSize));
        check("mobile user rows ≥16px font (fat tap targets)", rowFs >= 16, rowFs + "px");
        await mob.click("#mobileContactsBtn");
        await mob.waitForFunction(() => document.querySelector('#userList span[data-name="browser-alice"]'), null, { timeout: 5000 });
        const fpLayout = [];
        for(const width of [1280, 390, 320]) {
            await mob.setViewportSize({ width, height: 844 });
            fpLayout.push(await mob.evaluate(() =>
                [...DOM.userList.querySelectorAll("span[data-name]")].every(row => {
                    const fp = row.querySelector(".fingerprint");
                    const textRange = document.createRange();
                    textRange.selectNodeContents(fp);
                    const textBounds = textRange.getBoundingClientRect();
                    return fp.scrollWidth <= fp.clientWidth + 1 &&
                        [...row.querySelectorAll(".chatAction, .fileSend")].every(action => {
                            const button = action.getBoundingClientRect();
                            return textBounds.right <= button.left + 1 || textBounds.left >= button.right - 1 ||
                                textBounds.bottom <= button.top + 1 || textBounds.top >= button.bottom - 1;
                        });
                })));
        }
        await mob.setViewportSize({ width: 390, height: 844 });
        check("fingerprints wrap without covering user actions", fpLayout.every(Boolean),
            "1280px, 390px, 320px: " + JSON.stringify(fpLayout));
        await mob.evaluate(() => document.querySelector('#userList span[data-name="browser-alice"]').click());
        const chatView = await soft(() => mob.waitForFunction(() =>
            document.body.dataset.view === "chat" &&
            document.getElementById("browser-alice_tab") &&
            getComputedStyle(document.getElementById("chatList")).display === "none" &&
            DOM.chatInputArea.hidden === false &&
            getComputedStyle(DOM.chatInput).display !== "none" &&
            parseFloat(getComputedStyle(DOM.chatInput).fontSize) >= 16, null, { timeout: 5000 }));
        check("tapping a user row opens chat view + DM tab, input ≥16px", chatView);

        
        await mob.setViewportSize({ width: 390, height: 430 });
        await new Promise(r => setTimeout(r, 150));
        const kbd = await mob.evaluate(() => {
            const header = document.getElementById("header").getBoundingClientRect();
            const input = document.getElementById("chatInput").getBoundingClientRect();
            const msgs = document.getElementById("messages").getBoundingClientRect();
            return JSON.stringify({
                headerTop: header.top,
                inputBottom: input.bottom,
                msgsHeight: msgs.height,
                innerH: window.innerHeight,
                scrollY: window.scrollY,
                view: document.body.dataset.view
            });
        });
        const kbdv = JSON.parse(kbd);
        check("short viewport (keyboard) keeps header + messages visible and input on screen",
            kbdv.headerTop >= -1 && kbdv.msgsHeight > 40 && kbdv.inputBottom <= kbdv.innerH + 1 &&
            kbdv.scrollY === 0 && kbdv.view === "chat", kbd);
        await mob.setViewportSize({ width: 390, height: 844 });
        await new Promise(r => setTimeout(r, 100));

        await mob.click("#mobileContactsBtn");
        const backView = await mob.evaluate(() =>
            document.body.dataset.view === "list" &&
            getComputedStyle(document.getElementById("chatText")).display === "none" &&
            document.getElementById("mobileContactsBtn").classList.contains("active"));
        check("contacts toggle returns to contacts view", backView);

        await mob.click("#mobileMessagesBtn");
        const toggledChat = await mob.evaluate(() =>
            document.body.dataset.view === "chat" &&
            getComputedStyle(document.getElementById("chatText")).display !== "none" &&
            document.getElementById("mobileMessagesBtn").classList.contains("active"));
        check("messages toggle switches back to chat view", toggledChat);

        await mob.click("#mobileContactsBtn");
        await mob.evaluate(() => document.querySelector('#userList span[data-name="browser-alice"]').click());
        const reentry = await mob.evaluate(() => document.body.dataset.view === "chat");
        check("re-tapping an existing user re-enters chat view", reentry);
        await mob.close();

        
        const cookies = await alice.context().cookies();
        const nameCookie = cookies.find(c => c.name === "name");
        check("name cookie SameSite=Lax", !!nameCookie && nameCookie.sameSite === "Lax",
            JSON.stringify(nameCookie && { sameSite: nameCookie.sameSite }));

        /* Usernames that match Object.prototype properties must not alter
           trust or key state. Exercise real login, DH derivation, and DM. */
        {
            const reserved = [];
            for(const name of ["__proto__", "constructor", "toString"]) {
                const page = await browser.newPage();
                page.on("pageerror", e => errors.alice.push(name + ": " + String(e).split("\n")[0]));
                await page.goto(BASE);
                await page.fill("#nameInput", name);
                await page.press("#nameInput", "Enter");
                await page.waitForFunction(n => APP.name === n && APP.ready, name, { timeout: 5000 });
                await page.waitForFunction(() => APP.users.some(u => u.name === "browser-alice"), null, { timeout: 5000 });
                await page.evaluate(async () => { if(APP.blockedPeers["browser-alice"]) await trustPeerFingerprint("browser-alice"); });
                await alice.waitForFunction(n => APP.users.some(u => u.name === n), name, { timeout: 5000 });
                await alice.evaluate(async n => { if(APP.blockedPeers[n]) await trustPeerFingerprint(n); }, name);
                await page.fill("#chatInput", "/msg browser-alice reserved-" + name);
                await page.press("#chatInput", "Enter");
                await alice.waitForFunction(n => {
                    const list = APP.messages[n] || [];
                    return list.some(m => m.html.includes("reserved-" + n));
                }, name, { timeout: 5000 });
                const state = await page.evaluate(() => JSON.stringify({
                    secret: APP.secrets["browser-alice"],
                    blocked: !!APP.blockedPeers["browser-alice"],
                    inherited: Object.getPrototypeOf(APP.secrets) === null
                }));
                reserved.push({ name, state: JSON.parse(state) });
                await page.close();
            }
            check("reserved Object.prototype usernames retain real P-384 secrets and DM",
                reserved.every(r => /^[0-9a-f]{64}$/.test(r.state.secret) && !r.state.blocked && r.state.inherited),
                JSON.stringify(reserved));
        }

        /* Async protocol races: first DM key readiness, receipt ordering, and
           resume cancellation must not lose or resurrect state. */
        {
            const firstDm = await bob.evaluate(async () => {
                const peer = APP.users.find(u => u.name === "browser-alice");
                const secret = APP.secrets["browser-alice"], id = "12".repeat(32), ts = getFormattedUTCTimestamp();
                const ct = await encryptMessage("first-dm-race", id, secret, "browser-bob", 1, { sender: "browser-alice", ts });
                delete APP.secrets["browser-alice"];
                const originalDecrypt = decryptMessage;
                let release;
                decryptMessage = async (...args) => { await new Promise(r => setTimeout(r, 50)); return originalDecrypt(...args); };
                const pending = processMessage({ type: 1, sender: "browser-alice", recipient: "browser-bob", messageid: id, message: ct, ts });
                await new Promise(r => setTimeout(r, 5));
                APP.secrets["browser-alice"] = secret;
                await pending;
                decryptMessage = originalDecrypt;
                return (APP.messages["browser-alice"] || []).some(m => m.html.includes("first-dm-race"));
            });
            check("first DM waits for asynchronous peer secret readiness", firstDm);

            const receipt = await alice.evaluate(async () => {
                const id = "34".repeat(32), recipient = "browser-bob";
                const ts = getFormattedUTCTimestamp();
                const ciphertext = await encryptMessage("queued-receipt", id, APP.secrets[recipient], recipient, 1, { sender: APP.name, ts });
                const oldProcess = processMessage;
                processMessage = async message => { await new Promise(r => setTimeout(r, 75)); return oldProcess(message); };
                const queued = messageQueue.then(() => processMessage({ type: 1, sender: APP.name, recipient, message: ciphertext, messageid: id, ts }));
                messageQueue = queued.then(() => processReceipt({ messageid: id, sender: recipient, recipient: recipient }));
                await messageQueue;
                processMessage = oldProcess;
                const entry = (APP.messages[recipient] || []).find(m => m.id === id);
                return { entry, html: entry && entry.html, dom: !!document.getElementById(id), text: document.getElementById(id) && document.getElementById(id).textContent, active: APP.activeTab, messages: Object.keys(APP.messages) };
            });
            check("early receipts remain ordered behind sender message processing", !!(receipt && receipt.html && receipt.html.includes("✓")), JSON.stringify(receipt));

            const resume = await alice.evaluate(async () => {
                const id = "56".repeat(32), peer = "browser-bob", file = new File(["resume"], "resume.txt");
                const secret = APP.secrets[peer];
                const originalEncrypt = fileEncryptMeta;
                let release;
                fileEncryptMeta = (...args) => new Promise(resolve => { release = () => resolve(originalEncrypt(...args)); });
                FILES.tx[id] = { peer, file, name: "resume.txt", size: 4, blob: "", secret, seq: 1, emitted: 1, inflight: 0, inflightSeqs: {}, acked: {}, timer: null, running: false, paused: false, needsResume: true, peerOffline: false, done: false };
                const pending = filesTxResume(id);
                filesTxCleanup(id, "cancel-during-resume", false);
                release();
                await pending;
                fileEncryptMeta = originalEncrypt;
                return !FILES.tx[id] && document.querySelector(".fileIndTx") === null;
            });
            check("cancel during async file resume does not resurrect transfer", resume);
        }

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

main().catch(e => { console.error(e); process.exitCode = 1; });