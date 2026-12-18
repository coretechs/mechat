"use strict";

/* audit round 5 probes — read-only against the real server (no app changes).
   Ports 6595/6596/6597 (outside the established test cluster).
   Every probe prints what it observed; nothing here is a fix. */

const { spawn, execFileSync } = require("child_process");
const path = require("path");
const ROOT = path.join(__dirname, "..");
const io = require(path.join(ROOT, "node_modules/socket.io-client"));

const log = (...a) => console.log(...a);
const sleep = ms => new Promise(r => setTimeout(r, ms));

function startServer (port) {
    return new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ["app/server.js"], {
            cwd: ROOT,
            env: { ...process.env, NODE_CONFIG: JSON.stringify({ env: "test", port }) },
            stdio: ["ignore", "pipe", "pipe"]
        });
        let out = "";
        const timer = setTimeout(() => { child.kill("SIGKILL"); reject(new Error("startup timeout " + port)); }, 10000);
        child.stdout.on("data", c => {
            out += c;
            if(out.includes("Express server started")) {
                clearTimeout(timer);
                resolve({
                    child, port, base: "http://localhost:" + port,
                    stop () { child.kill("SIGKILL"); }
                });
            }
        });
        child.stderr.on("data", c => { out += c; });
        child.on("error", reject);
    });
}

function connect (base) {
    return io(base, { "force new connection": true, reconnection: false, transports: ["websocket"] });
}

function ack (socket, event, ...args) {
    return new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error("ack timeout " + event)), 5000);
        socket.emit(event, ...args, res => { clearTimeout(t); resolve(res); });
    });
}

async function named (base, name) {
    const s = connect(base);
    await new Promise((res, rej) => { const t = setTimeout(() => rej(new Error("init timeout")), 5000); s.once("init", () => { clearTimeout(t); res(); }); });
    const r = await ack(s, "set name", name);
    if(!r.success) throw new Error("set name failed: " + name);
    return s;
}

function cpuTicks (pid) {
    const st = require("fs").readFileSync("/proc/" + pid + "/stat", "utf8");
    const parts = st.split(" "); /* field 14 utime, 15 stime (1-based 14/15) */
    return (parseInt(parts[13], 10) + parseInt(parts[14], 10)) / 100; /* seconds */
}

const SALT64 = () => "ab".repeat(32);

async function main () {
    /* ================= P1: receipt event has no rate limit ================ */
    log("=== P1: receipt flood (server 6595) ===");
    let s1 = await startServer(6595);
    try {
        const victim = await named(s1.base, "victim");
        const attacker = await named(s1.base, "attacker");
        let received = 0;
        victim.on("receipt", () => { received++; });

        /* contrast: every OTHER event is bucketed — set name 30x rapid */
        let nameOk = 0;
        for(let i = 0; i < 30; i++) {
            const r = await ack(attacker, "set name", "alt" + i);
            if(r.success) nameOk++;
            await ack(attacker, "set name", "attacker");
        }
        log("set name 30x rapid → " + nameOk + " accepted (bucket capacity 5, as expected when throttled)");

        const sent = 20000;
        const t0 = process.hrtime.bigint();
        for(let i = 0; i < sent; i++) {
            attacker.emit("receipt", { messageid: i.toString(16).padStart(64, "0"), sender: "victim", recipient: "attacker" });
        }
        await sleep(4000); /* let the relay drain */
        const secs = Number(process.hrtime.bigint() - t0) / 1e9;
        log("receipts sent: " + sent + "  victim received: " + received + "  in " + secs.toFixed(1) + "s");
        log("→ relay rate " + Math.round(received / Math.max(secs, 0.001)) + "/s, throttled? " + (received < sent * 0.9 ? "YES" : "NO — unbounded"));

        /* victim-side per-receipt cost: processReceipt scans the tab cache
           (≤500 entries, linear string compare) — simulated in node V8 */
        const cache = Array.from({ length: 500 }, () => ({ id: "ab".repeat(32), html: "<x>✗</x>" }));
        const target = "0".repeat(63) + "f"; /* never matches → full scan */
        let t1 = performance.now();
        const R = 20000;
        for(let i = 0; i < R; i++) for(const e of cache) if(e.id === target) break;
        const perReceiptUs = (performance.now() - t1) / R * 1000;
        log("victim processReceipt scan: 500-entry cache, no match: " + perReceiptUs.toFixed(1) + " µs/receipt");
        const rate = Math.round(received / Math.max(secs, 0.001));
        log("→ at the observed relay rate, one victim tab burns " + (perReceiptUs * 1e-6 * rate).toFixed(2) + " core-seconds per second of wall time (" + (perReceiptUs * 1e-6 * rate * 100).toFixed(0) + "% of one core)");
    }
    finally { s1.stop(); }
    await sleep(300);

    /* ================= P2: connection flood, quadratic broadcasts ========= */
    log("");
    log("=== P2: connection flood (server 6596) ===");
    const s2 = await startServer(6596);
    try {
        const N = 300;
        let usersPayload = 0, roomsPayload = 0;
        const sockets = [];
        const t0 = Date.now();
        for(let i = 0; i < N; i++) {
            const s = connect(s2.base);
            sockets.push(s);
            await new Promise((res, rej) => {
                const t = setTimeout(() => rej(new Error("init timeout " + i)), 5000);
                s.once("init", () => { clearTimeout(t); res(); });
                s.once("users", u => { usersPayload = JSON.stringify(u).length; });
            });
            await ack(s, "set name", "u" + i);
        }
        const connectSecs = (Date.now() - t0) / 1000;
        await sleep(500);
        const last = sockets[sockets.length - 1];
        last.once("rooms", r => { roomsPayload = JSON.stringify(r).length; });
        await ack(last, "set name", "u299x"); /* trigger broadcastRooms */
        await sleep(500);
        log("connected " + N + " named sockets in " + connectSecs.toFixed(1) + "s (each connect = [name] connected broadcast to all)");
        log("users broadcast payload: " + usersPayload + " bytes → x" + N + " recipients = " + (usersPayload * N / 1e6).toFixed(1) + " MB per single users broadcast");
        log("rooms broadcast payload: " + roomsPayload + " bytes (empty room list)");

        /* churn: 5 rounds of disconnect+reconnect 60 sockets */
        const t1 = cpuTicks(s2.child.pid), t1wall = Date.now();
        for(let round = 0; round < 5; round++) {
            for(let i = 0; i < 60; i++) sockets[i].disconnect();
            for(let i = 0; i < 60; i++) {
                const s = connect(s2.base);
                await new Promise(res => { const t = setTimeout(res, 5000); s.once("init", () => { clearTimeout(t); res(); }); });
                await ack(s, "set name", "c" + round + "_" + i);
                sockets[i] = s;
            }
            await sleep(400);
        }
        const churnSecs = (Date.now() - t1wall) / 1000;
        const churnCpu = cpuTicks(s2.child.pid) - t1;
        log("churn: 5 × (60 disconnect + 60 reconnect, each with identity) = " + 600 + " identity events in " + churnSecs.toFixed(1) + "s");
        log("server CPU during churn: " + (churnCpu / churnSecs * 100).toFixed(0) + "% of one core");

        /* full teardown burst */
        const t2 = cpuTicks(s2.child.pid), t2wall = Date.now();
        sockets.forEach(s => s.disconnect());
        await sleep(3000);
        const downSecs = (Date.now() - t2wall) / 1000;
        const downCpu = cpuTicks(s2.child.pid) - t2;
        log("teardown: all " + N + " disconnected → " + downSecs.toFixed(1) + "s settle, server CPU " + (downCpu / Math.max(downSecs, 0.1) * 100).toFixed(0) + "% of one core during the burst window");
        log("note: every disconnect also ships the full users+rooms list to every remaining socket; payload grows with N, recipients grow with N");
    }
    finally { s2.stop(); }
    await sleep(300);

    /* ============ P3: room name squatting + anon room info ================ */
    log("");
    log("=== P3: room squatting (server 6597) ===");
    const s3 = await startServer(6597);
    try {
        const attacker = await named(s3.base, "attacker");
        const squatHash = "cd".repeat(32);
        const r1 = await ack(attacker, "join room", "squat", squatHash);
        log("attacker joins NONEXISTENT #squat with arbitrary hash → success: " + r1.success);

        let seenRoom = null;
        attacker.on("rooms", r => { seenRoom = r.find(x => x.room === "#squat") || null; });
        await ack(attacker, "set name", "attacker"); /* force rooms broadcast */
        await sleep(400);
        log("#squat visible in room list? " + JSON.stringify(seenRoom));

        const victim = await named(s3.base, "victim");
        const r2 = await ack(victim, "join room", "squat", "828308a2cfbb4b2d7c0f40896b2df68c99324aad2df104eab5ad2570cf898426");
        log("victim tries to open #squat (empty-password wire hash) → " + JSON.stringify(r2.message && r2.message.message));

        /* anonymous socket (no name) room existence/salt oracle */
        const anon = connect(s3.base);
        await new Promise(res => { const t = setTimeout(res, 5000); anon.once("init", () => { clearTimeout(t); res(); }); });
        const info = await ack(anon, "room info", "squat");
        log("ANONYMOUS socket (no name) 'room info squat' → salt: " + (info.salt ? info.salt.slice(0, 8) + "… (" + info.salt.length + " hex)" : null));
        anon.disconnect();

        attacker.disconnect();
        await sleep(1000); /* server prune on disconnect */
        const r3 = await ack(victim, "join room", "squat", "828308a2cfbb4b2d7c0f40896b2df68c99324aad2df104eab5ad2570cf898426");
        log("after squatter leaves, victim's empty-password join → success: " + r3.success + " (name released)");
    }
    finally { s3.stop(); }
    await sleep(300);

    /* ================= P9: 1MB JSON payload per message =================== */
    log("");
    log("=== P9: oversized payload (server 6595) ===");
    const s4 = await startServer(6595);
    try {
        const a = await named(s4.base, "alice");
        const evil = "x".repeat(1e6);
        let t = performance.now();
        JSON.parse(JSON.stringify({ type: 1, message: "aa", recipient: "ghost", evil }));
        log("node JSON.parse of a 1MB field object: " + (performance.now() - t).toFixed(1) + " ms (server pays this per such packet; allowlist drops it AFTER parsing)");
        a.emit("message", { type: 1, message: "aa", recipient: "ghost", evil });
        await sleep(500);
        const home = await fetch(s4.base + "/").then(r => r.status);
        log("server alive after 1MB packet (HTTP / → " + home + "), packet dropped silently (no such user)");
        log("note: engine.io default maxHttpBufferSize = 1MB — the protocol's real max is ~131KB hex (file chunk); the gap is parseable junk per packet");
    }
    finally { s4.stop(); }
    await sleep(300);
}

const guard = setTimeout(() => { log("GLOBAL TIMEOUT — aborting"); process.exit(1); }, 180000);
main()
    .then(() => { clearTimeout(guard); log(""); log("ALL PROBES DONE"); process.exit(0); })
    .catch(err => { clearTimeout(guard); log("PROBE ERROR: " + (err && err.stack || err)); process.exit(1); });
