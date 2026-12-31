"use strict";



const { test, after } = require("node:test");
const assert = require("node:assert");
const { createHash } = require("node:crypto");
const { spawn } = require("child_process");
const path = require("path");
const { startServer, connect, ack, nextEvent, namedClient, validP384PublicKey, OPENROOMHASH } = require("./harness");

const sha256hex = s => createHash("sha256").update(s).digest("hex");

const mid = s => sha256hex("mid-" + s);
const ROOT = path.join(__dirname, "..");

const servers = [];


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

function validKey () { return validP384PublicKey(); }



test("malformed anonymous error payload does not terminate the process", async () => {
    const server = await fresh(6788);
    const s = connect(server);
    await nextEvent(s, "init");
    s.emit("error", { toString: null, valueOf: null });
    await survives(server, "anonymous-error-payload");
    s.close();
});


test("set name without ack callback — name set, broadcast sent, server alive", async () => {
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

test("join room without ack callback — room joined, notice sent, server alive", async () => {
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

test("set pubkey without ack callback — key stored, users broadcast, server alive", async () => {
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

test("leave room without ack callback — room left, notice sent, server alive", async () => {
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



test("message without recipient / null / no-arg / scalar — dropped, server alive", async () => {
    const server = await fresh(6775);
    const s = connect(server);
    await nextEvent(s, "init");
    await ack(s, "set name", "malformed");

    s.emit("message", { type: 1, message: "no-recipient", messageid: mid("m1") }); 
    s.emit("message", null);
    s.emit("message");
    s.emit("message", 42);
    await survives(server, "malformed-message");

    
    const got = waitForMessage(s, m => m.message === "still-works");
    s.emit("message", { type: 1, recipient: "malformed", message: "still-works", messageid: mid("m2") });
    assert.ok(await got);
    s.close();
});

test("non-string room / non-string hash on join and leave — rejected, server alive", async () => {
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

    
    const joined = await ack(s, "join room", "#strguard", OPENROOMHASH);
    assert.strictEqual(joined.success, true, "valid join rejected after guards");
    s.close();
});



test("receipt from unknown sender dropped, server alive; known sender still relayed", async () => {
    const server = await fresh(6777);
    const alice = connect(server);
    await nextEvent(alice, "init");
    await ack(alice, "set name", "rcpt-a");

    const intruder = connect(server);
    await nextEvent(intruder, "init");
    await ack(intruder, "set name", "rcpt-i");
    intruder.emit("receipt", { messageid: mid("ghost"), sender: "nobody-here", recipient: "rcpt-a" });
    await survives(server, "receipt-unknown-sender");

    
    const bob = await namedClient(server, "rcpt-b");
    const aliceGetsReceipt = nextEvent(alice, "receipt");
    bob.emit("receipt", { messageid: mid("m9"), sender: "rcpt-a", recipient: "rcpt-b" });
    const receipt = await aliceGetsReceipt;
    assert.strictEqual(receipt.messageid, mid("m9"));

    alice.close();
    bob.close();
    intruder.close();
});



test("pubkey matrix — string rejected, all-zero rejected, NaN array rejected, valid accepted", async () => {
    const server = await fresh(6778);
    const s = connect(server);
    await nextEvent(s, "init");
    await ack(s, "set name", "pkval");

    
    const asString = await ackOr(s, "set pubkey", ["0123456789abcdef0123456789abcdef"]);
    assert.ok(asString, "ack never answered");
    assert.strictEqual(asString.success, false, "string pubkey accepted");

    /* all-zero array: degenerate (same Z for any peer) — rejected by rule */
    const allZero = await ackOr(s, "set pubkey", [Array(97).fill(0)]);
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
    const nanArr = await ackOr(s, "set pubkey", [Array(97).fill(NaN)]);
    assert.ok(nanArr, "ack never answered (server died on NaN pubkey?)");
    assert.strictEqual(nanArr.success, false, "NaN pubkey accepted");

    await survives(server, "pubkey-validation");
    s.close();
});

test("malformed and off-curve P-384 pubkeys rejected, valid still accepted", async () => {
    const server = await fresh(6781);
    const valid = validKey();
    const badKeys = [
        Array(97).fill(0), [4, ...Array(96).fill(0)],
        valid.slice(0, -1), [...valid, 0],
        [3, ...valid.slice(1)], [2, ...valid.slice(1)],
        [4, ...valid.slice(1).map(b => b ^ 0xff)]
    ];

    for(let i = 0; i < badKeys.length; i++) {
        const sock = await namedClient(server, "p384bad-" + i);
        const bad = badKeys[i];
        const result = await ackOr(sock, "set pubkey", [bad]);
        assert.ok(result, "ack never answered for malformed key " + i);
        assert.strictEqual(result.success, false, "invalid pubkey accepted at index " + i);
        assert.match(result.message.message, /invalid pubkey/);
        sock.close();
    }

    /* valid key still works after the rejections */
    const good = await namedClient(server, "loword-good");
    const ok = await ackOr(good, "set pubkey", [validKey()]);
    assert.ok(ok);
    assert.strictEqual(ok.success, true, "valid pubkey rejected ");
    await survives(server, "ds01-loworder");
    good.close();
});



test("last member disconnects — room history deleted (debug endpoint)", async () => {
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
        
        assert.ok(!after.roomHashes.includes("#pruneroom"),
            "orphan hash survived disconnect prune: " + JSON.stringify(after));
    }
    finally {
        mini.child.kill("SIGKILL");
    }
});



test("set pubkey spam — 30 emits bucketed, users broadcasts coalesced", async () => {
    const server = await fresh(6780);
    const victim = connect(server);
    await nextEvent(victim, "init");
    await ack(victim, "set name", "spam-v");

    let usersEvents = 0;
    victim.on("users", () => usersEvents++);

    const flooder = connect(server);
    await nextEvent(flooder, "init");
    await ack(flooder, "set name", "spam-a");

    const pubKey = validKey();
    let accepted = 0, limited = 0;
    for(let i = 0; i < 30; i++) {
        const result = await ackOr(flooder, "set pubkey", [pubKey], 1000);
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
    flooder.close();
});


/* Resolve true when NO message matching pred arrives within the window. */
async function dropped (socket, pred, timeoutMs = 1200) {
    return await waitForMessage(socket, pred, timeoutMs).then(() => true).catch(() => false) === false;
}

test("server boots with cwd=app/ (package.json read is __dirname-relative)", async () => {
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

test("rename moves the DM route — old name dead, new name live", async () => {
    const server = await fresh(6787);
    const alice = await namedClient(server, "map-a");
    const bob = await namedClient(server, "map-b");

    const renamed = await ack(alice, "set name", "map-z");
    assert.strictEqual(renamed.success, true);

    
    bob.emit("message", { type: 1, recipient: "map-a", message: "b4-old", messageid: mid("b4-1") });
    assert.strictEqual(await dropped(alice, m => m.message === "b4-old"), true,
        "DM to the old name still routed");

    
    const got = waitForMessage(alice, m => m.message === "b4-new");
    bob.emit("message", { type: 1, recipient: "map-z", message: "b4-new", messageid: mid("b4-2") });
    assert.ok(await got, "DM to the new name dropped");

    alice.close();
    bob.close();
});

test("everyone leaves — messages, hash and salt pruned (debug endpoint)", async () => {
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

test("type/messageid validation — invalid class, junk id, cross-branch dropped; valid delivered", async () => {
    const server = await fresh(6786);
    const alice = await namedClient(server, "case-a");
    await ack(alice, "join room", "#caseroom", OPENROOMHASH);
    const bob = await namedClient(server, "case-b");
    await ack(bob, "join room", "#caseroom", OPENROOMHASH);

    /* room branch: unknown render class, object id, 65-char id, DM-typed */
    alice.emit("message", { type: 9, recipient: "#caseroom", message: "case-type9", messageid: mid("case-1"), hash: OPENROOMHASH });
    alice.emit("message", { type: 2, recipient: "#caseroom", message: "case-objid", messageid: {}, hash: OPENROOMHASH });
    alice.emit("message", { type: 2, recipient: "#caseroom", message: "case-longid", messageid: "x".repeat(65), hash: OPENROOMHASH });
    alice.emit("message", { type: 1, recipient: "#caseroom", message: "case-dmintoroom", messageid: mid("case-4"), hash: OPENROOMHASH });
    assert.strictEqual(await dropped(bob, m => m.message === "case-type9"), true, "type 9 room message delivered");
    assert.strictEqual(await dropped(bob, m => m.message === "case-objid"), true, "object messageid delivered");
    assert.strictEqual(await dropped(bob, m => m.message === "case-longid"), true, "65-char messageid delivered");
    assert.strictEqual(await dropped(bob, m => m.message === "case-dmintoroom"), true, "DM-typed room message delivered");

    
    const ok = waitForMessage(bob, m => m.message === "case-ok");
    alice.emit("message", { type: 2, recipient: "#caseroom", message: "case-ok", messageid: mid("case-5"), hash: OPENROOMHASH });
    assert.ok(await ok, "valid room message dropped by the guards");

    /* DM branch: room-typed dropped, DM delivered */
    bob.emit("message", { type: 2, recipient: "case-a", message: "case-roomtodm", messageid: mid("case-6") });
    assert.strictEqual(await dropped(alice, m => m.message === "case-roomtodm"), true, "room-typed DM delivered");

    const dm = waitForMessage(alice, m => m.message === "case-dm");
    bob.emit("message", { type: 1, recipient: "case-a", message: "case-dm", messageid: mid("case-7") });
    assert.ok(await dm, "valid DM dropped by the guards");

    alice.close();
    bob.close();
});



test("messageid must be 64 lowercase hex when present", async () => {
    const server = await fresh(6594);
    const alice = await namedClient(server, "a4-a");
    const bob = await namedClient(server, "a4-b");

    alice.emit("message", { type: 1, recipient: "a4-b", message: "a4-short", messageid: "m1" });
    alice.emit("message", { type: 1, recipient: "a4-b", message: "a4-upper", messageid: mid("a4").toUpperCase() });
    alice.emit("message", { type: 1, recipient: "a4-b", message: "a4-long", messageid: "a".repeat(65) });
    const anyDropped = await dropped(bob, m => /^a4-/.test(m.message), 1200);
    assert.strictEqual(anyDropped, true, "non-64-hex messageid delivered");

    
    const ok = waitForMessage(bob, m => m.message === "a4-ok");
    alice.emit("message", { type: 1, recipient: "a4-b", message: "a4-ok", messageid: mid("a4") });
    assert.ok(await ok, "64-hex messageid dropped");

    alice.close();
    bob.close();
});
