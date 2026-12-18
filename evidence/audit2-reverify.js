/* audit round 4 — post-fix re-verification (tasks 25/26).
   Re-runs the audit2-probe attack surface against the fixed server and
   asserts the NEW expected behavior. Run: node evidence/audit2-reverify.js */
"use strict";

const { spawn } = require("child_process");
const http = require("http");
const sha256 = require("js-sha256");
const { pbkdf2Sync } = require("node:crypto");
const { io } = require("socket.io-client");

const PORT = 6594;
const BASE = "http://127.0.0.1:" + PORT;
const OPENROOMSALT = "0".repeat(32);
const OPENROOMHASH = pbkdf2Sync("", Buffer.from(OPENROOMSALT, "hex"), 50000, 32, "sha256").toString("hex");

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

function emit (s, ev, ...args) { return new Promise(resolve => s.emit(ev, ...args, resolve)); }

(async () => {
    const server = spawn("node", ["app/server.js"], {
        env: { ...process.env, NODE_CONFIG: JSON.stringify({ env: "test", port: PORT }) },
        stdio: ["ignore", "pipe", "pipe"]
    });
    await new Promise(r => setTimeout(r, 800));

    const out = [];
    const say = (...a) => { out.push(a.join(" ")); console.log(...a); };
    let fails = 0;
    const expect = (name, ok, detail) => { if(!ok) fails++; say((ok ? "PASS" : "FAIL") + " — " + name + (detail !== undefined ? " (" + detail + ")" : "")); };

    const alice = await connect();
    await emit(alice, "set name", "alice");
    await emit(alice, "set pubkey", Array.from({ length: 32 }, (_, i) => i + 1));
    const key = pbkdf2Sync("s3cret", Buffer.from(OPENROOMSALT, "hex"), 50000, 32, "sha256").toString("hex");
    const joinRes = await emit(alice, "join room", "#probe", key, OPENROOMSALT);
    expect("join #probe (PBKDF2 wire hash)", joinRes.success === true);

    /* --- A-1: the oracle is throttled ---------------------------------- */
    const wrong = await get("/messages/probe?hash=deadbeef");
    const right = await get("/messages/probe?hash=" + key);
    expect("A-1 gate: wrong hash 404, PBKDF2 key 200", wrong.status === 404 && right.status === 200, wrong.status + "/" + right.status);

    const t0 = process.hrtime.bigint();
    const N = 500;
    let ok200 = 0, c429 = 0;
    for(let i = 0; i < N; i++) {
        const r = await get("/messages/probe?hash=" + pbkdf2Sync("guess" + i, Buffer.from(OPENROOMSALT, "hex"), 50000, 32, "sha256").toString("hex"));
        if(r.status === 200) ok200++;
        if(r.status === 429) c429++;
    }
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    /* pre-fix: 500 guesses in ~70ms, unlimited. Post-fix: every guess costs
       a PBKDF2 (50k iters) AND the bucket caps throughput at 1 token / 2s */
    say(`A-1: ${N} PBKDF2 guesses in ${(ms / 1000).toFixed(1)}s -> ${ok200}×200, ${c429}×429`);
    expect("A-1: bucket throttles the flood", c429 > N / 2, c429 + " of " + N + " throttled");

    /* --- A-2: field allowlist ------------------------------------------ */
    const bob = await connect();
    await emit(bob, "set name", "bob");
    await emit(bob, "join room", "#probe", key, OPENROOMSALT);
    await new Promise(r => setTimeout(r, 300));

    await new Promise(r => setTimeout(r, 2500)); /* let the bucket refill 1 token for the dump */
    alice.emit("message", { type: 2, recipient: "#probe", hash: key, message: sha256.hex("aa") + sha256.hex("bb"), messageid: sha256.hex("mid"), evil: "E".repeat(200000), nested: { a: [1, 2, 3] } });
    await new Promise(r => setTimeout(r, 300));
    const roomDump = await get("/messages/probe?hash=" + key);
    const dumpMsgs = JSON.parse(roomDump.body).messages;
    const last = dumpMsgs[dumpMsgs.length - 1];
    say("A-2: stored keys:", Object.keys(last).join(","));
    expect("A-2: allowlisted fields only", !("evil" in last) && !("nested" in last) && roomDump.body.length < 1000, "dump len " + roomDump.body.length);

    /* --- A-4: messageid charset — observed on bob's socket, not HTTP ---- */
    function nextRoomMsg (s, timeoutMs) {
        return new Promise(resolve => {
            const timer = setTimeout(() => { s.off("message", h); resolve(null); }, timeoutMs);
            function h (m) { if(m.type === 2 && m.recipient === "#probe" && m.message !== sha256.hex("aa") + sha256.hex("bb")) { clearTimeout(timer); s.off("message", h); resolve(m); } }
            s.on("message", h);
        });
    }
    alice.emit("message", { type: 2, recipient: "#probe", hash: key, message: "bbcc", messageid: '" onload="x' });
    const bogus = await nextRoomMsg(bob, 800);
    alice.emit("message", { type: 2, recipient: "#probe", hash: key, message: "ddff", messageid: sha256.hex("goodid") });
    const good = await nextRoomMsg(bob, 2000);
    expect("A-4: non-hex messageid dropped, 64-hex relayed", bogus === null && !!good, "bogus=" + (bogus ? "DELIVERED" : "dropped") + " good=" + (!!good));

    /* --- A-3s: zero-byte slot leak -------------------------------------- */
    let capHit = null;
    alice.on("message", m => { if(m.message && m.message.includes("concurrent file sends")) capHit = m.message; });
    for(let i = 0; i < 9; i++) {
        alice.emit("file:begin", { to: "bob", id: String(i).padStart(64, "0"), size: 0, blob: "00" });
    }
    await new Promise(r => setTimeout(r, 300));
    expect("A-3s: 9 zero-byte begins leak no slot", capHit === null, capHit || "no cap message");

    alice.close(); bob.close();
    server.kill();
    say("\n" + (fails ? fails + " FAILED" : "all re-verifications passed"));
    process.exit(fails ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });