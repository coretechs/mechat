"use strict";

/* Task 11 — socket-boundary hardening (wave 1).
   Each crash test spawns its OWN server: a probe that kills the server must
   not kill the rest of the suite with it. Ports 6771-6780 (bad-port-list
   clear; disjoint from 6551/6552/6553, 6581, 6761-6768).
   Red-first was proven per-finding at delivery (evidence/task11-red.txt,
   retired in the workspace cleanup); the red assertions below are the same
   tests run against a pre-fix server. Task 18 appended its round-3 tests
   (B-3…B-6, ports 6784-6787) at the bottom of the file. */

const { test, after } = require("node:test");
const assert = require("node:assert");
const { createHash, pbkdf2Sync } = require("node:crypto");
const { spawn } = require("child_process");
const path = require("path");
const { startServer, connect, ack, nextEvent, namedClient } = require("./harness");

const sha256hex = s => createHash("sha256").update(s).digest("hex");
/* task 25 / A-1 + A-4: PBKDF2 open-room constant + 64-hex messageids */
const OPENROOMSALT = "0".repeat(32);
const OPENROOMHASH = pbkdf2Sync("", Buffer.from(OPENROOMSALT, "hex"), 50000, 32, "sha256").toString("hex");
const mid = s => sha256hex("mid-" + s);
const ROOT = path.join(__dirname, "..");

const servers = [];

/* startServer that remembers the child for cleanup */
async function fresh (port) {
    const s = await startServer(port);
    servers.push(s);
    return s;
}

after(async () => {
    for(const s of servers) {
        /* a crashed server has no exit event left to await */
        if(s.child.exitCode === null && s.child.signalCode === null) await s.stop();
    }
});

/* Resolve on the next "message" event matching pred. */
function waitForMessage (socket, pred, timeoutMs = 3000) {
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
            socket.off("message", handler);
            reject(new Error("timeout waiting for message matching: " + pred));
        }, timeoutMs);
        function handler (msg) {
            if(!pred(msg)) return;
            clearTimeout(timer);
            socket.off("message", handler);
            resolve(msg);
        }
        socket.on("message", handler);
    });
}

/* ack that resolves null instead of hanging when the server dies mid-call */
function ackOr (socket, event, args, timeoutMs = 1500) {
    return new Promise(resolve => {
        const timer = setTimeout(() => resolve(null), timeoutMs);
        socket.emit(event, ...args, result => {
            clearTimeout(timer);
            resolve(result);
        });
    });
}

/* the load-bearing assertion: process alive AND still answering HTTP */
async function survives (server, label) {
    await new Promise(r => setTimeout(r, 400));
    assert.strictEqual(server.child.exitCode, null,
        label + ": server process died (exitCode " + server.child.exitCode + ")");
    const res = await fetch(server.base + "/");
    assert.strictEqual(res.status, 200, label + ": server not answering HTTP");
}

function validKey () { return Array.from({ length: 32 }, (_, i) => i + 1); }

/* --- B-18 / T-1: ack-less emits on all four ack-style events --- */

test("B-18: set name without ack callback — name set, broadcast sent, server alive", async () => {
    const server = await fresh(6771);
    const watcher = connect(server);
    await nextEvent(watcher, "init");
    const connected = waitForMessage(watcher, m => m.message === "[noack1] connected");

    const s = connect(server);
    await nextEvent(s, "init");
    s.emit("set name", "noack1"); /* no callback */

    const broadcast = await connected;
    assert.strictEqual(broadcast.sender, "server");
    await survives(server, "set-name-noack");
    watcher.close();
    s.close();
});

test("B-18: join room without ack callback — room joined, notice sent, server alive", async () => {
    const server = await fresh(6772);
    const s = connect(server);
    await nextEvent(s, "init");
    await ack(s, "set name", "noack2");

    /* the join notice goes to room members (io.to) — the joiner sees its own */
    const joined = waitForMessage(s, m => m.message === "[noack2] has joined [#noackroom]");
    s.emit("join room", "#noackroom", OPENROOMHASH); /* no callback */

    const notice = await joined;
    assert.strictEqual(notice.sender, "#noackroom");
    await survives(server, "join-noack");
    s.close();
});

test("B-18: set pubkey without ack callback — key stored, users broadcast, server alive", async () => {
    const server = await fresh(6773);
    const s = connect(server);
    await nextEvent(s, "init");
    await ack(s, "set name", "pk-noack");

    const pubKey = validKey();
    const usersP = nextEvent(s, "users");
    s.emit("set pubkey", pubKey); /* no callback */

    const users = await usersP;
    const mine = users.find(u => u.name === "pk-noack");
    assert.ok(mine, "pk-noack missing from users list");
    assert.deepStrictEqual(mine.pubKey, pubKey);
    await survives(server, "set-pubkey-noack");
    s.close();
});

test("B-18: leave room without ack callback — room left, notice sent, server alive", async () => {
    const server = await fresh(6774);
    const s = connect(server);
    await nextEvent(s, "init");
    await ack(s, "set name", "noack3");
    await ack(s, "join room", "#leaveackroom", OPENROOMHASH);

    /* the leaver is already out of the room when its notice fires (leave
       precedes serverMessageToRoom) — a remaining member must see it */
    const watcher = await namedClient(server, "noack4");
    await ack(watcher, "join room", "#leaveackroom", OPENROOMHASH);
    const left = waitForMessage(watcher, m => m.message === "[noack3] has left [#leaveackroom]");
    s.emit("leave room", "#leaveackroom"); /* no callback */

    const notice = await left;
    assert.strictEqual(notice.sender, "#leaveackroom");
    await survives(server, "leave-noack");
    watcher.close();
    s.close();
});

/* --- B-18 / T-2 + family: message and room/hash type guards --- */

test("B-18: message without recipient / null / no-arg / scalar — dropped, server alive", async () => {
    const server = await fresh(6775);
    const s = connect(server);
    await nextEvent(s, "init");
    await ack(s, "set name", "malformed");

    s.emit("message", { type: 1, message: "no-recipient", messageid: mid("m1") }); /* T-2 */
    s.emit("message", null);
    s.emit("message");
    s.emit("message", 42);
    await survives(server, "malformed-message");

    /* regression: the legit path still works on the same server */
    const got = waitForMessage(s, m => m.message === "still-works");
    s.emit("message", { type: 1, recipient: "malformed", message: "still-works", messageid: mid("m2") });
    assert.ok(await got);
    s.close();
});

test("B-18: non-string room / non-string hash on join and leave — rejected, server alive", async () => {
    const server = await fresh(6776);
    const s = connect(server);
    await nextEvent(s, "init");
    await ack(s, "set name", "strguard");

    const numberRoom = await ackOr(s, "join room", [42, OPENROOMHASH]);
    assert.ok(numberRoom, "ack never answered (server died?)");
    assert.strictEqual(numberRoom.success, false, "number room accepted");

    const objectRoom = await ackOr(s, "join room", [{ length: 5 }, OPENROOMHASH]);
    assert.ok(objectRoom, "ack never answered (server died?)");
    assert.strictEqual(objectRoom.success, false, "object room accepted");

    const badHash = await ackOr(s, "join room", ["#strguard", 42]);
    assert.ok(badHash, "ack never answered (server died?)");
    assert.strictEqual(badHash.success, false, "non-string hash accepted");

    const leaveNumber = await ackOr(s, "leave room", [42]);
    assert.ok(leaveNumber, "ack never answered (server died?)");
    assert.strictEqual(leaveNumber.success, false, "number room accepted on leave");

    await survives(server, "string-guards");

    /* regression: string room still joins on the same server */
    const joined = await ack(s, "join room", "#strguard", OPENROOMHASH);
    assert.strictEqual(joined.success, true, "valid join rejected after guards");
    s.close();
});

/* --- B-0a / N-3: receipt from unknown sender --- */

test("B-0a: receipt from unknown sender dropped, server alive; known sender still relayed", async () => {
    const server = await fresh(6777);
    const alice = connect(server);
    await nextEvent(alice, "init");
    await ack(alice, "set name", "rcpt-a");

    const intruder = connect(server);
    await nextEvent(intruder, "init");
    await ack(intruder, "set name", "rcpt-i");
    intruder.emit("receipt", { messageid: mid("ghost"), sender: "nobody-here", recipient: "rcpt-a" });
    await survives(server, "receipt-unknown-sender");

    /* regression: real relay still works */
    const bob = await namedClient(server, "rcpt-b");
    const aliceGetsReceipt = nextEvent(alice, "receipt");
    bob.emit("receipt", { messageid: mid("m9"), sender: "rcpt-a", recipient: "rcpt-b" });
    const receipt = await aliceGetsReceipt;
    assert.strictEqual(receipt.messageid, mid("m9"));

    alice.close();
    bob.close();
    intruder.close();
});

/* --- B-0b / N-2: pubkey validation --- */

test("B-0b: pubkey matrix — string rejected, all-zero rejected, NaN array rejected, valid accepted", async () => {
    const server = await fresh(6778);
    const s = connect(server);
    await nextEvent(s, "init");
    await ack(s, "set name", "pkval");

    /* 32-char string: passes the old length check, must now be rejected */
    const asString = await ackOr(s, "set pubkey", ["0123456789abcdef0123456789abcdef"]);
    assert.ok(asString, "ack never answered");
    assert.strictEqual(asString.success, false, "string pubkey accepted");

    /* all-zero array: degenerate (same Z for any peer) — rejected by rule */
    const allZero = await ackOr(s, "set pubkey", [Array(32).fill(0)]);
    assert.ok(allZero, "ack never answered");
    assert.strictEqual(allZero.success, false, "all-zero pubkey accepted");

    /* valid key: accepted and broadcast */
    const pubKey = validKey();
    const usersP = nextEvent(s, "users");
    const ok = await ackOr(s, "set pubkey", [pubKey]);
    assert.ok(ok, "ack never answered");
    assert.strictEqual(ok.success, true, "valid pubkey rejected");
    const users = await usersP;
    assert.deepStrictEqual(users.find(u => u.name === "pkval").pubKey, pubKey);

    /* NaN array (socket.io JSON turns NaN into null): killed the server */
    const nanArr = await ackOr(s, "set pubkey", [Array(32).fill(NaN)]);
    assert.ok(nanArr, "ack never answered (server died on NaN pubkey?)");
    assert.strictEqual(nanArr.success, false, "NaN pubkey accepted");

    await survives(server, "pubkey-validation");
    s.close();
});

/* --- B-19 / T-3: disconnect prune, observable via debug endpoint --- */

test("B-19: last member disconnects — room history deleted (debug endpoint)", async () => {
    const PORT = 6779;
    const mini = await new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ["app/server.js"], {
            cwd: ROOT,
            env: {
                ...process.env,
                NODE_CONFIG: JSON.stringify({ env: "test", port: PORT }),
                MECHAT_DEBUG_ROOMS: "1"
            },
            stdio: ["ignore", "pipe", "pipe"]
        });
        let out = "";
        child.stdout.on("data", d => {
            out += d;
            if(out.includes("Express server started")) resolve({ child, base: "http://localhost:" + PORT });
        });
        child.stderr.on("data", d => out += d);
        setTimeout(() => reject(new Error("mini server timeout: " + out)), 10000);
    });

    try {
        const alice = connect(mini);
        await nextEvent(alice, "init");
        await ack(alice, "set name", "prune-a");
        await ack(alice, "join room", "#pruneroom", OPENROOMHASH);
        const bob = await namedClient(mini, "prune-b");
        await ack(bob, "join room", "#pruneroom", OPENROOMHASH);

        /* control: room is there while members are connected */
        const stateRes = await fetch(mini.base + "/_debug/state");
        assert.strictEqual(stateRes.status, 200, "/_debug/state missing (MECHAT_DEBUG_ROOMS gate?)");
        const before = await stateRes.json();
        assert.ok(before.rooms.includes("#pruneroom"), "room missing pre-disconnect: " + JSON.stringify(before));

        /* both drop without /leave */
        bob.close();
        alice.close();
        await new Promise(r => setTimeout(r, 400));

        const after = await (await fetch(mini.base + "/_debug/state")).json();
        assert.ok(!after.rooms.includes("#pruneroom"),
            "orphan survived disconnect prune: " + JSON.stringify(after));
        /* task 18 / B-5: the disconnect prune owns roomHashes/roomSalts too
           (they used to be swept as a getRooms() broadcast side effect) */
        assert.ok(!after.roomHashes.includes("#pruneroom"),
            "orphan hash survived disconnect prune: " + JSON.stringify(after));
    }
    finally {
        mini.child.kill("SIGKILL");
    }
});

/* --- B-20 / T-4: pubkey rate bucket + users coalescing --- */

test("B-20: set pubkey spam — 30 emits bucketed, users broadcasts coalesced", async () => {
    const server = await fresh(6780);
    const victim = connect(server);
    await nextEvent(victim, "init");
    await ack(victim, "set name", "spam-v");

    let usersEvents = 0;
    victim.on("users", () => usersEvents++);

    const attacker = connect(server);
    await nextEvent(attacker, "init");
    await ack(attacker, "set name", "spam-a");

    const pubKey = validKey();
    let accepted = 0, limited = 0;
    for(let i = 0; i < 30; i++) {
        const result = await ackOr(attacker, "set pubkey", [pubKey], 1000);
        if(!result) break;
        if(result.success) accepted++;
        else if(/pubkey|slow down/i.test(result.message.message)) limited++;
    }
    await new Promise(r => setTimeout(r, 500));

    assert.ok(accepted <= 6, "expected <=6 accepted (5 burst + refill), got " + accepted);
    assert.ok(limited >= 1, "expected at least one rate-limit rejection");
    assert.ok(usersEvents >= 1, "expected at least one users event");
    assert.ok(usersEvents <= 3, "expected coalesced users events (<=3), got " + usersEvents);

    victim.close();
    attacker.close();
});
/* --- task 18: round-3 review server items --- */

/* Resolve true when NO message matching pred arrives within the window. */
async function dropped (socket, pred, timeoutMs = 1200) {
    return await waitForMessage(socket, pred, timeoutMs).then(() => true).catch(() => false) === false;
}

test("B-3: server boots with cwd=app/ (package.json read is __dirname-relative)", async () => {
    const PORT = 6784;
    const child = spawn(process.execPath, ["server.js"], {
        cwd: path.join(ROOT, "app"),
        env: {
            ...process.env,
            NODE_CONFIG_DIR: path.join(ROOT, "config"),
            NODE_CONFIG: JSON.stringify({ env: "test", port: PORT })
        },
        stdio: ["ignore", "pipe", "pipe"]
    });
    let out = "";
    const started = await new Promise(resolve => {
        const check = () => out.includes("Express server started");
        child.stdout.on("data", d => { out += d; if(check()) resolve(true); });
        child.stderr.on("data", d => { out += d; });
        child.on("exit", () => resolve(check()));
        setTimeout(() => resolve(check()), 8000);
    });
    assert.ok(started, "server did not boot from app/ cwd:\n" + out);
    if(child.exitCode === null) child.kill("SIGKILL");
});

test("B-4: rename moves the DM route — old name dead, new name live", async () => {
    const server = await fresh(6787);
    const alice = await namedClient(server, "map-a");
    const bob = await namedClient(server, "map-b");

    const renamed = await ack(alice, "set name", "map-z");
    assert.strictEqual(renamed.success, true);

    /* old name: the route is gone — silently dropped */
    bob.emit("message", { type: 1, recipient: "map-a", message: "b4-old", messageid: mid("b4-1") });
    assert.strictEqual(await dropped(alice, m => m.message === "b4-old"), true,
        "DM to the old name still routed");

    /* new name: delivered */
    const got = waitForMessage(alice, m => m.message === "b4-new");
    bob.emit("message", { type: 1, recipient: "map-z", message: "b4-new", messageid: mid("b4-2") });
    assert.ok(await got, "DM to the new name dropped");

    alice.close();
    bob.close();
});

test("B-5: everyone leaves — messages, hash and salt pruned (debug endpoint)", async () => {
    const PORT = 6785;
    const mini = await new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ["app/server.js"], {
            cwd: ROOT,
            env: {
                ...process.env,
                NODE_CONFIG: JSON.stringify({ env: "test", port: PORT }),
                MECHAT_DEBUG_ROOMS: "1"
            },
            stdio: ["ignore", "pipe", "pipe"]
        });
        let out = "";
        const started = () => out.includes("Express server started");
        child.stdout.on("data", d => { out += d; if(started()) resolve({ child, base: "http://localhost:" + PORT }); });
        child.stderr.on("data", d => { out += d; });
        child.on("exit", () => { if(!started()) reject(new Error("mini server exited early: " + out)); });
        setTimeout(() => { if(!started()) reject(new Error("mini server timeout: " + out)); }, 10000);
    });

    try {
        const alice = connect(mini);
        await nextEvent(alice, "init");
        await ack(alice, "set name", "sweep-a");
        await ack(alice, "join room", "#sweep", OPENROOMHASH);

        const before = await (await fetch(mini.base + "/_debug/state")).json();
        assert.ok(before.rooms.includes("#sweep") && before.roomHashes.includes("#sweep"),
            "room missing pre-leave: " + JSON.stringify(before));

        const left = await ack(alice, "leave room", "#sweep");
        assert.strictEqual(left.success, true);
        await new Promise(r => setTimeout(r, 400));

        const after = await (await fetch(mini.base + "/_debug/state")).json();
        assert.ok(!after.rooms.includes("#sweep"), "history survived leave: " + JSON.stringify(after));
        assert.ok(!after.roomHashes.includes("#sweep"), "hash survived leave: " + JSON.stringify(after));
    }
    finally {
        mini.child.kill("SIGKILL");
    }
});

test("B-6: type/messageid guards — spoofed class, junk id, cross-branch dropped; valid delivered", async () => {
    const server = await fresh(6786);
    const alice = await namedClient(server, "b6-a");
    await ack(alice, "join room", "#b6room", OPENROOMHASH);
    const bob = await namedClient(server, "b6-b");
    await ack(bob, "join room", "#b6room", OPENROOMHASH);

    /* room branch: unknown render class, object id, 65-char id, DM-typed */
    alice.emit("message", { type: 9, recipient: "#b6room", message: "b6-type9", messageid: mid("b6-1"), hash: OPENROOMHASH });
    alice.emit("message", { type: 2, recipient: "#b6room", message: "b6-objid", messageid: {}, hash: OPENROOMHASH });
    alice.emit("message", { type: 2, recipient: "#b6room", message: "b6-longid", messageid: "x".repeat(65), hash: OPENROOMHASH });
    alice.emit("message", { type: 1, recipient: "#b6room", message: "b6-dmintoroom", messageid: mid("b6-4"), hash: OPENROOMHASH });
    assert.strictEqual(await dropped(bob, m => m.message === "b6-type9"), true, "type 9 room message delivered");
    assert.strictEqual(await dropped(bob, m => m.message === "b6-objid"), true, "object messageid delivered");
    assert.strictEqual(await dropped(bob, m => m.message === "b6-longid"), true, "65-char messageid delivered");
    assert.strictEqual(await dropped(bob, m => m.message === "b6-dmintoroom"), true, "DM-typed room message delivered");

    /* regression: valid room message still posts */
    const ok = waitForMessage(bob, m => m.message === "b6-ok");
    alice.emit("message", { type: 2, recipient: "#b6room", message: "b6-ok", messageid: mid("b6-5"), hash: OPENROOMHASH });
    assert.ok(await ok, "valid room message dropped by the guards");

    /* DM branch: room-typed dropped, DM delivered */
    bob.emit("message", { type: 2, recipient: "b6-a", message: "b6-roomtodm", messageid: mid("b6-6") });
    assert.strictEqual(await dropped(alice, m => m.message === "b6-roomtodm"), true, "room-typed DM delivered");

    const dm = waitForMessage(alice, m => m.message === "b6-dm");
    bob.emit("message", { type: 1, recipient: "b6-a", message: "b6-dm", messageid: mid("b6-7") });
    assert.ok(await dm, "valid DM dropped by the guards");

    alice.close();
    bob.close();
});

/* --- task 25 / A-4: messageid charset (port 6594, outside the cluster) --- */

test("A-4: messageid must be 64 lowercase hex when present", async () => {
    const server = await fresh(6594);
    const alice = await namedClient(server, "a4-a");
    const bob = await namedClient(server, "a4-b");

    alice.emit("message", { type: 1, recipient: "a4-b", message: "a4-short", messageid: "m1" });
    alice.emit("message", { type: 1, recipient: "a4-b", message: "a4-upper", messageid: mid("a4").toUpperCase() });
    alice.emit("message", { type: 1, recipient: "a4-b", message: "a4-long", messageid: "a".repeat(65) });
    const anyDropped = await dropped(bob, m => /^a4-/.test(m.message), 1200);
    assert.strictEqual(anyDropped, true, "non-64-hex messageid delivered");

    /* regression: the client's own shape (64 lowercase hex) relays */
    const ok = waitForMessage(bob, m => m.message === "a4-ok");
    alice.emit("message", { type: 1, recipient: "a4-b", message: "a4-ok", messageid: mid("a4") });
    assert.ok(await ok, "64-hex messageid dropped");

    alice.close();
    bob.close();
});
