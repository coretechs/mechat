/* audit round 4 (Dec 17 2026): probe the new-audit candidate findings.
   Read-only against the real server. Run: node evidence/audit2-probe.js */
"use strict";

const { spawn } = require("child_process");
const http = require("http");
const sha256 = require("js-sha256");
const { io } = require("socket.io-client");

const PORT = 6594;
const BASE = "http://127.0.0.1:" + PORT;

function get (path) {
    return new Promise((resolve) => {
        const req = http.get(BASE + path, res => {
            let body = "";
            res.on("data", c => body += c);
            res.on("end", () => resolve({ status: res.statusCode, body }));
        });
        req.on("error", e => resolve({ status: "ERR", body: String(e) }));
    });
}

function connect () {
    return new Promise(resolve => {
        const s = io(BASE, { transports: ["websocket"] });
        s.on("connect", () => resolve(s));
    });
}

function setName (s, name) {
    return new Promise(resolve => s.emit("set name", name, resolve));
}

function setPubKey (s, key) {
    return new Promise(resolve => s.emit("set pubkey", key, resolve));
}

function emit (s, ev, ...args) { return new Promise(resolve => s.emit(ev, ...args, resolve)); }

(async () => {
    const server = spawn("node", ["app/server.js"], {
        env: { ...process.env, NODE_CONFIG: JSON.stringify({ env: "test", port: PORT }) },
        stdio: ["ignore", "pipe", "pipe"]
    });
    let log = "";
    server.stdout.on("data", d => log += d);
    server.stderr.on("data", d => log += d);
    await new Promise(r => setTimeout(r, 800));

    const out = [];
    const say = (...a) => { out.push(a.join(" ")); console.log(...a); };

    /* --- F-A: /messages/:room hash oracle --------------------------------
       create #probe with password "s3cret", then hammer the route with
       wrong/correct hashes and time it. */
    const alice = await connect();
    say("alice set name:", (await setName(alice, "alice")).success);
    say("alice set pubkey:", (await setPubKey(alice, Array.from({ length: 32 }, (_, i) => i + 1))).success);
    const joinRes = await emit(alice, "join room", "#probe", sha256.hex("s3cret"), null);
    say("join #probe:", joinRes.success, joinRes.message && joinRes.message.message);

    const wrong = await get("/messages/probe?hash=deadbeef");
    const right = await get("/messages/probe?hash=" + sha256.hex("s3cret"));
    const nohash = await get("/messages/probe");
    say("F-A GET wrong hash:", wrong.status, "| right hash:", right.status, "| no hash:", nohash.status);

    const t0 = process.hrtime.bigint();
    const N = 500;
    let hits = 0;
    for(let i = 0; i < N; i++) {
        const r = await get("/messages/probe?hash=" + sha256.hex("guess" + i));
        if(r.status === 200) hits++;
    }
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    say(`F-A oracle: ${N} sequential guesses in ${ms.toFixed(0)}ms (${(ms / N).toFixed(2)}ms/guess), hits=${hits}`);
    /* parallel rate too */
    const t1 = process.hrtime.bigint();
    await Promise.all(Array.from({ length: 50 }, (_, i) => get("/messages/probe?hash=" + sha256.hex("par" + i + Date.now()))));
    say("F-A 50 parallel guesses in", (Number(process.hrtime.bigint() - t1) / 1e6).toFixed(0) + "ms");

    /* --- F-B: message object relayed/stored with arbitrary extra fields -- */
    const evil = "E".repeat(200000);
    alice.emit("message", { type: 2, recipient: "#probe", hash: sha256.hex("s3cret"), message: "deadbeef", messageid: "abc123", evil: evil, nested: { a: [1, 2, 3] } });
    await new Promise(r => setTimeout(r, 300));
    const bob = await connect();
    let history = null;
    bob.on("messages", msgs => { history = msgs; });
    await emit(bob, "set name", "bob");
    await setPubKey(bob, Array.from({ length: 32 }, (_, i) => 33 - i));
    await emit(bob, "join room", "#probe", sha256.hex("s3cret"), null);
    await new Promise(r => setTimeout(r, 300));
    if(history && history.length) {
        const m = history[history.length - 1];
        say("F-B keys on stored/relayed message:", Object.keys(m).join(","), "| evil length:", m.evil ? m.evil.length : "ABSENT");
    } else say("F-B history empty?! keys:", history && history.length);
    const roomDump = await get("/messages/probe?hash=" + sha256.hex("s3cret"));
    say("F-B /messages/probe body length:", roomDump.body.length, "| evil in dump:", roomDump.body.includes("EEEE"));

    /* --- F-C: messageid charset (server-side) ----------------------------- */
    alice.emit("message", { type: 1, recipient: "bob", message: "aa", messageid: '" onload="x' });
    await new Promise(r => setTimeout(r, 300));
    say("F-C: emitted messageid='\" onload=\"x (64-char hex check would reject); server relayed without error (client-side check)");

    /* --- F-D: /js/:file.js prototype lookup ------------------------------- */
    for(const f of ["main.js", "thirdparty.js", "constructor.js", "tostring.js", "hasownproperty.js"]) {
        const r = await get("/js/" + f);
        say("F-D /js/" + f, "->", r.status, "| len", r.body.length, "| head:", JSON.stringify(r.body.slice(0, 40)));
    }

    /* --- F-E: room info existence oracle (known, confirm shape) ------------ */
    const ri1 = await emit(alice, "room info", "#probe");
    const ri2 = await emit(alice, "room info", "#nosuchroom");
    say("F-E room info #probe:", JSON.stringify(ri1), "| #nosuchroom:", JSON.stringify(ri2));

    /* --- F-F: zero-byte file send (server-side state) ----------------------
       file:begin carries NO ack server-side — fire and forget. A zero-byte
       send emits no chunks; the server only deletes send state in the chunk
       handler, so entries pile up. Client-side the sender also never gets a
       done (no ack ever arrives) and aborts WITHOUT notifying (notify=false
       on the abort path) — the slot should leak. Confirm: 9 zero-byte
       begins, the 9th gets the cap message. */
    for(let i = 0; i < 9; i++) {
        alice.emit("file:begin", { to: "bob", id: String(i).padStart(64, "0"), size: 0, blob: "00" });
    }
    let capHit = null;
    alice.on("message", m => { if(m.message && m.message.includes("concurrent file sends")) capHit = m.message; });
    alice.emit("file:begin", { to: "bob", id: "b".repeat(64), size: 0, blob: "00" });
    await new Promise(r => setTimeout(r, 300));
    say("F-F: 9 zero-byte begins + 1 more →", capHit || "no cap message (slots leaked?)");

    alice.close(); bob.close();
    server.kill();
    console.log("\n--- server log tail ---\n" + log.split("\n").slice(-6).join("\n"));
    process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });