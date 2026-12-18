"use strict";

/* audit round 5 probe P2 (corrected): connection flood, quadratic broadcasts.
   Trigger map (from server.js):
     broadcastUsers  ← set pubkey, disconnect
     broadcastRooms  ← join room, leave room, set pubkey, disconnect
     broadcastMessage("connected/renamed/disconnected") ← set name, disconnect
   So the users-list amplifier fires on every pubkey set and every disconnect. */

const { spawn } = require("child_process");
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
        const timer = setTimeout(() => { child.kill("SIGKILL"); reject(new Error("startup timeout " + port)); }, 15000);
        child.stdout.on("data", c => {
            out += c;
            if(out.includes("Express server started")) {
                clearTimeout(timer);
                resolve({ child, port, base: "http://localhost:" + port, stop () { child.kill("SIGKILL"); } });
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
        const t = setTimeout(() => reject(new Error("ack timeout " + event)), 8000);
        socket.emit(event, ...args, res => { clearTimeout(t); resolve(res); });
    });
}

function cpuTicks (pid) {
    const st = require("fs").readFileSync("/proc/" + pid + "/stat", "utf8");
    const parts = st.split(" ");
    return (parseInt(parts[13], 10) + parseInt(parts[14], 10)) / 100;
}

async function identity (base, name) {
    const s = connect(base);
    await new Promise((res, rej) => {
        const t = setTimeout(() => rej(new Error("init timeout " + name)), 8000);
        s.once("init", () => { clearTimeout(t); res(); });
    });
    await ack(s, "set name", name);
    await ack(s, "set pubkey", Array.from({ length: 32 }, (_, i) => (i + 7) % 256));
    return s;
}

async function main () {
    const N = 1000;
    const s = await startServer(6596);
    try {
        /* dedicated capture socket: records EVERY users/rooms broadcast payload */
        const cap = connect(s.base);
        let maxUsers = 0, usersEvents = 0, maxRooms = 0;
        cap.on("users", u => { usersEvents++; const b = JSON.stringify(u).length; if(b > maxUsers) maxUsers = b; });
        cap.on("rooms", r => { const b = JSON.stringify(r).length; if(b > maxRooms) maxRooms = b; });
        await new Promise((res, rej) => {
            const t = setTimeout(() => rej(new Error("cap init timeout")), 8000);
            cap.once("init", () => { clearTimeout(t); res(); });
        });

        const sockets = [];
        const t0 = cpuTicks(s.child.pid), t0w = Date.now();
        for(let i = 0; i < N; i++) sockets.push(await identity(s.base, "u" + i));
        await sleep(700); /* let the trailing-edge coalescers flush */
        const upSecs = (Date.now() - t0w) / 1000;
        const upCpu = cpuTicks(s.child.pid) - t0;
        log("brought up " + N + " named+pubkey sockets in " + upSecs.toFixed(1) + "s; server CPU " + (upCpu / upSecs * 100).toFixed(0) + "% of one core over the whole phase");
        log("observed users broadcasts: " + usersEvents + " (each = one pubkey-set burst, coalesced 100ms)");
        log("LARGEST users payload: " + maxUsers + " bytes  →  ×" + N + " recipients = " + (maxUsers * N / 1e6).toFixed(1) + " MB serialized per single users broadcast");
        log("largest rooms payload: " + maxRooms + " bytes (no rooms yet)");

        /* churn: 5 rounds × (100 disconnect + 100 reconnect with identity) */
        const t1 = cpuTicks(s.child.pid), t1w = Date.now();
        for(let round = 0; round < 5; round++) {
            for(let i = 0; i < 100; i++) sockets[i].disconnect();
            for(let i = 0; i < 100; i++) sockets[i] = await identity(s.base, "c" + round + "_" + i);
            await sleep(300);
        }
        await sleep(500);
        const chSecs = (Date.now() - t1w) / 1000;
        const chCpu = cpuTicks(s.child.pid) - t1;
        log("churn: 1000 identity events (100 disconnect + 100 reconnect × 5) in " + chSecs.toFixed(1) + "s");
        log("server CPU over churn: " + (chCpu / chSecs * 100).toFixed(0) + "% of one core  (each disconnect shipped the ~" + (maxUsers / 1000).toFixed(0) + "KB users list to ~1000 remaining sockets)");

        /* full teardown */
        const t2 = cpuTicks(s.child.pid), t2w = Date.now();
        sockets.forEach(x => x.disconnect());
        await sleep(5000);
        const tdSecs = (Date.now() - t2w) / 1000;
        const tdCpu = cpuTicks(s.child.pid) - t2;
        log("teardown: all " + N + " disconnected; server CPU " + (tdCpu / Math.max(tdSecs, 0.1) * 100).toFixed(0) + "% of one core over the 5s settle window");
        log("quadratic term: teardown alone ≈ " + N + " disconnects × (" + maxUsers + " B × " + N + " recipients) ≈ " + (maxUsers * N * N / 1e9).toFixed(2) + " GB serialized in the burst");
    }
    finally { s.stop(); }
}

const guard = setTimeout(() => { log("GLOBAL TIMEOUT"); process.exit(1); }, 240000);
main().then(() => { clearTimeout(guard); process.exit(0); })
      .catch(err => { clearTimeout(guard); log("PROBE ERROR: " + (err && err.stack || err)); process.exit(1); });
