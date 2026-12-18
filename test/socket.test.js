"use strict";

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { createHash } = require("node:crypto");
const { startServer, connect, ack, nextEvent, namedClient } = require("./harness");

const sha256hex = s => createHash("sha256").update(s).digest("hex");
const OPENROOMHASH = sha256hex("");

let server;

before(async () => { server = await startServer(6552); });
after(() => server.stop());

/* Resolve on the next "message" event matching pred. */
function waitForMessage (socket, pred, timeoutMs = 5000) {
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
            socket.off("message", handler);
            reject(new Error("timeout waiting for message: " + pred));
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

test("init handshake: version + instance", async () => {
    const socket = connect(server);
    const init = await nextEvent(socket, "init");
    assert.strictEqual(init.version, require("../package.json").version);
    assert.strictEqual(typeof init.instance, "number");
    socket.close();
});

test("new connection is prompted to choose a name", async () => {
    const socket = connect(server);
    /* prompt is emitted with init — register before awaiting anything */
    const prompt = waitForMessage(socket, m => m.type === 7 && /please enter a name/.test(m.message));
    await nextEvent(socket, "init");
    assert.ok(await prompt);
    socket.close();
});

test("set name succeeds and broadcasts connection", async () => {
    const watcher = connect(server);
    await nextEvent(watcher, "init");
    const connected = waitForMessage(watcher, m => m.sender === "server" && m.message === "[alice] connected");

    const alice = await namedClient(server, "alice");
    const broadcast = await connected;
    assert.strictEqual(broadcast.sender, "server");
    watcher.close();
    alice.close();
});

test("set name rejects duplicate, too long, and bad characters", async () => {
    const a = await namedClient(server, "dup");
    const dupe = connect(server);
    await nextEvent(dupe, "init");

    const dup = await ack(dupe, "set name", "dup");
    assert.strictEqual(dup.success, false);
    assert.match(dup.message.message, /name unavailable/);

    const toolong = await ack(dupe, "set name", "x".repeat(21));
    assert.strictEqual(toolong.success, false);
    assert.match(toolong.message.message, /longer than 20/);

    const badchars = await ack(dupe, "set name", "bad name!");
    assert.strictEqual(badchars.success, false);
    assert.match(badchars.message.message, /alphanumeric/);

    dupe.close();
    a.close();
});

test("set pubkey stores a 32-byte key and appears in users list", async () => {
    const alice = connect(server);
    await nextEvent(alice, "init");
    await ack(alice, "set name", "pubuser");

    const pubKey = Array.from({ length: 32 }, (_, i) => i);
    const usersEvent = nextEvent(server === null ? alice : alice, "users");
    const result = await ack(alice, "set pubkey", pubKey);
    assert.strictEqual(result.success, true);

    const users = (await usersEvent).find(u => u.name === "pubuser");
    assert.ok(users, "pubuser missing from users list");
    assert.deepStrictEqual(users.pubKey, pubKey);
    alice.close();
});

test("message before choosing a name is rejected", async () => {
    const socket = connect(server);
    await nextEvent(socket, "init");
    const rejected = waitForMessage(socket, m => m.type === 4 && /choose a name/.test(m.message));
    socket.emit("message", { type: 1, recipient: "whoever", message: "hello" });
    assert.ok(await rejected);
    socket.close();
});

test("direct messages are delivered to sender and recipient", async () => {
    const alice = await namedClient(server, "dm-alice");
    const bob = await namedClient(server, "dm-bob");

    const bobGets = waitForMessage(bob, m => m.sender === "dm-alice" && m.recipient === "dm-bob");
    const aliceGets = waitForMessage(alice, m => m.sender === "dm-alice" && m.recipient === "dm-bob");

    alice.emit("message", { type: 1, recipient: "dm-bob", message: "encrypted-hello", messageid: "m1" });

    assert.strictEqual((await bobGets).message, "encrypted-hello");
    assert.strictEqual((await aliceGets).message, "encrypted-hello");
    alice.close();
    bob.close();
});

test("room join: create with password hash, wrong password rejected", async () => {
    const alice = await namedClient(server, "room-alice");
    const pass = "s3cret";

    /* server emits "messages" before the join ack — register first */
    const history = nextEvent(alice, "messages");
    const joined = await ack(alice, "join room", "#ptest", sha256hex(pass));
    assert.strictEqual(joined.success, true);
    assert.match(joined.message.message, /joined room \[#ptest\]/);

    assert.ok(Array.isArray(await history));

    const bob = await namedClient(server, "room-bob");
    const wrong = await ack(bob, "join room", "#ptest", sha256hex("wrong"));
    assert.strictEqual(wrong.success, false);
    assert.match(wrong.message.message, /invalid password/);

    const right = await ack(bob, "join room", "#ptest", sha256hex(pass));
    assert.strictEqual(right.success, true);

    alice.close();
    bob.close();
});

test("room join: name over 20 characters rejected", async () => {
    const alice = await namedClient(server, "longroom");
    const result = await ack(alice, "join room", "#r".repeat(21), OPENROOMHASH);
    assert.strictEqual(result.success, false);
    assert.match(result.message.message, /longer than 20/);
    alice.close();
});

test("room name charset: markup name rejected, charset-legal name accepted", async () => {
    const alice = await namedClient(server, "charset-a");

    /* X-2: 15 chars, under the length cap — only the charset rule rejects */
    const bad = await ack(alice, "join room", "#<svg onload=x>", OPENROOMHASH);
    assert.strictEqual(bad.success, false, "markup room name accepted");
    assert.match(bad.message.message, /room name can only contain/);

    /* positive control: the accepted charset actually joins */
    const good = await ack(alice, "join room", "#ok.name-1_2+3", OPENROOMHASH);
    assert.strictEqual(good.success, true, "charset-legal room name rejected");
    alice.close();
});

test("room messages: broadcast with correct hash, rejected without", async () => {
    const alice = await namedClient(server, "msg-alice");
    await ack(alice, "join room", "#msgroom", OPENROOMHASH);

    const bob = await namedClient(server, "msg-bob");
    await ack(bob, "join room", "#msgroom", OPENROOMHASH);

    const bobGets = waitForMessage(bob, m => m.sender === "msg-alice" && m.recipient === "#msgroom");
    alice.emit("message", { type: 2, recipient: "#msgroom", message: "room-hello", id: "r1", hash: OPENROOMHASH });
    assert.strictEqual((await bobGets).message, "room-hello");

    /* wrong hash: message is silently dropped, room still works */
    const aliceGets = waitForMessage(alice, m => m.message === "after-bad-hash");
    bob.emit("message", { type: 2, recipient: "#msgroom", message: "bad-hash", id: "r2", hash: sha256hex("nope") });
    alice.emit("message", { type: 2, recipient: "#msgroom", message: "after-bad-hash", id: "r3", hash: OPENROOMHASH });
    assert.strictEqual((await aliceGets).message, "after-bad-hash");

    alice.close();
    bob.close();
});

test("rooms list reports room, lock flag and users", async () => {
    const alice = await namedClient(server, "list-alice");
    const roomsEvent = nextEvent(alice, "rooms");
    await ack(alice, "join room", "#listroom", sha256hex("pw"));

    let rooms = (await roomsEvent).filter(r => r && r.room === "#listroom");
    assert.strictEqual(rooms.length, 1);
    assert.strictEqual(rooms[0].hash, true, "password room flagged as locked");
    assert.deepStrictEqual(rooms[0].users, ["list-alice"]);

    alice.close();
});

test("rooms list: sorted alphabetically, no null holes", async () => {
    const alice = await namedClient(server, "order-alice");

    /* join in reverse-alpha order so insertion order != sorted order */
    await ack(alice, "join room", "#zulu", OPENROOMHASH);
    await ack(alice, "join room", "#alpha", OPENROOMHASH);

    /* read the live list: a second client joins, triggering a rooms broadcast */
    const watcher = connect(server);
    await nextEvent(watcher, "init");
    const bob = await namedClient(server, "order-bob");
    const roomsP = nextEvent(watcher, "rooms");
    await ack(bob, "join room", "#beta", OPENROOMHASH);
    const rooms = await roomsP;

    /* no holes: every entry is a real object */
    for(const entry of rooms) {
        assert.ok(entry && typeof entry === "object", "null/undefined hole in rooms list: " + JSON.stringify(rooms));
        assert.strictEqual(typeof entry.room, "string");
        assert.strictEqual(typeof entry.hash, "boolean");
        assert.ok(Array.isArray(entry.users));
    }

    /* sorted by room name */
    const names = rooms.map(r => r.room);
    assert.deepStrictEqual(names, [...names].sort(), "rooms not sorted: " + JSON.stringify(names));

    watcher.close();
    alice.close();
    bob.close();
});

test("leave room: notification, then history gone when empty", async () => {
    const alice = await namedClient(server, "leave-alice");
    await ack(alice, "join room", "#leaveroom", OPENROOMHASH);

    const left = await ack(alice, "leave room", "#leaveroom");
    assert.strictEqual(left.success, true);

    const res = await fetch(server.base + "/messages/leaveroom");
    assert.strictEqual(res.status, 404, "empty room deleted -> no JSON, falls through");
    alice.close();
});

test("overlong message rejected at the server cap", async () => {
    const alice = await namedClient(server, "big-alice");
    const rejected = waitForMessage(alice, m => m.type === 4 && /32836/.test(m.message));
    alice.emit("message", { type: 1, recipient: "big-alice", message: "x".repeat(32837), messageid: "big1" });
    assert.ok(await rejected);
    alice.close();
});

test("receipt relayed back to original sender", async () => {
    const alice = await namedClient(server, "rc-alice");
    const bob = await namedClient(server, "rc-bob");

    const aliceGetsReceipt = nextEvent(alice, "receipt");
    bob.emit("receipt", { messageid: "m9", sender: "rc-alice", recipient: "rc-bob" });
    const receipt = await aliceGetsReceipt;
    assert.strictEqual(receipt.messageid, "m9");

    alice.close();
    bob.close();
});

test("disconnect broadcasts and clears the user from rooms list", async () => {
    const watcher = connect(server);
    await nextEvent(watcher, "init");
    const gone = waitForMessage(watcher, m => m.message === "[disco] disconnected");

    const disco = await namedClient(server, "disco");
    await ack(disco, "join room", "#discoro", OPENROOMHASH);
    disco.close();

    const broadcast = await gone;
    assert.strictEqual(broadcast.sender, "server");
    watcher.close();
});

/* --- task 8: robustness --- */

test("message flood: burst of 13 -> 10 delivered, overflow rate-limited", async () => {
    const alice = await namedClient(server, "flood-a");
    const bob = await namedClient(server, "flood-b");

    let delivered = 0;
    let limited = 0;
    bob.on("message", m => { if(/^f\d+$/.test(m.message)) delivered++; });
    alice.on("message", m => { if(/sending too fast/.test(m.message)) limited++; });

    for(let i = 0; i < 13; i++) {
        alice.emit("message", { type: 1, recipient: "flood-b", message: "f" + i, messageid: "flood-" + i });
    }
    await new Promise(r => setTimeout(r, 500));

    assert.strictEqual(delivered, 10, "expected 10 delivered, got " + delivered);
    assert.ok(limited >= 1, "expected at least one rate-limit notice");

    alice.close();
    bob.close();
});

test("room join spam: 12-room burst -> overflow rejected", async () => {
    const alice = await namedClient(server, "spam-a");
    let ok = 0, limited = 0;
    for(let i = 0; i < 12; i++) {
        const result = await ack(alice, "join room", "#spam" + i, OPENROOMHASH);
        if(result.success) ok++;
        else if(/too many room changes/.test(result.message.message)) limited++;
    }
    assert.strictEqual(ok, 10, "expected 10 joins, got " + ok);
    assert.ok(limited >= 1, "expected a room rate-limit rejection");

    for(let i = 0; i < 10; i++) await ack(alice, "leave room", "#spam" + i);
    alice.close();
});

test("rename loop: 8 renames in a burst -> overflow rejected", async () => {
    const alice = connect(server);
    await nextEvent(alice, "init");
    let ok = 0, limited = 0;
    for(let i = 0; i < 8; i++) {
        const result = await ack(alice, "set name", "loop" + i);
        if(result.success) ok++;
        else if(/too many name changes/.test(result.message.message)) limited++;
    }
    assert.strictEqual(ok, 5, "expected 5 renames, got " + ok);
    assert.ok(limited >= 1, "expected a name rate-limit rejection");
    alice.close();
});

test("last member disconnects: room history pruned, no orphan", async () => {
    const alice = await namedClient(server, "orphan-a");
    const bob = await namedClient(server, "orphan-b");
    await ack(alice, "join room", "#orphan", OPENROOMHASH);
    await ack(bob, "join room", "#orphan", OPENROOMHASH);

    /* populate history */
    const got = nextEvent(bob, "message");
    alice.emit("message", { type: 2, recipient: "#orphan", message: "enc", messageid: "orph-1", hash: OPENROOMHASH });
    await got;

    /* both disconnect without /leave — socket.io drops them from the room,
       the disconnect handler must delete the emptied room's history */
    bob.close();
    alice.close();
    await new Promise(r => setTimeout(r, 300));

    /* observable: roomHashes pruned by getRooms, and a rejoin starts fresh
       (the pre-fix orphan survived in messages[] — memory-only — so the
       check is that rejoin history is empty AND the room is gone) */
    const carol = await namedClient(server, "orphan-c");
    const histP = nextEvent(carol, "messages");
    await ack(carol, "join room", "#orphan", OPENROOMHASH);
    const hist = await histP;
    assert.strictEqual(hist.length, 0, "orphaned history resurrected: " + JSON.stringify(hist));
    carol.close();
});

test("server-tab history capped at 500", async () => {
    /* HOST broadcasts come from set-name notices. 500+ are needed to exceed
       the cap, but the name bucket (5 burst, 1/6s refill) makes 500 renames
       take ~10 minutes. Proven in two parts:
       1. the invariant: /messages never exceeds 500 at any observation point
       2. the mechanism: a mini server with MECHAT_MAX_HISTORY=5 driven with
          12 host broadcasts (test below) */
    const res = await fetch(server.base + "/messages");
    const body = await res.json();
    assert.ok(Array.isArray(body.messages));
    assert.ok(body.messages.length <= 500, "history exceeded cap: " + body.messages.length);
});

test("server-tab history cap splices oldest (direct)", async () => {
    const { spawn } = require("child_process");
    const io = require("socket.io-client");
    const path = require("path");
    const PORT = 6553;

    const mini = await new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ["app/server.js"], {
            cwd: path.join(__dirname, ".."),
            env: { ...process.env, NODE_CONFIG: JSON.stringify({ env: "test", port: PORT }), MECHAT_MAX_HISTORY: "5" },
            stdio: ["ignore", "pipe", "pipe"]
        });
        let out = "";
        child.stdout.on("data", d => {
            out += d;
            if(out.includes("Express server started")) resolve({ child });
        });
        child.stderr.on("data", d => out += d);
        setTimeout(() => reject(new Error("mini server timeout: " + out)), 10000);
    });

    try {
        for(let i = 0; i < 12; i++) {
            const s = io("http://localhost:" + PORT, { reconnection: false });
            await new Promise(r => s.once("init", r));
            await new Promise(r => s.emit("set name", "mini" + i, r));
            s.close();
            await new Promise(r => setTimeout(r, 30));
        }
        await new Promise(r => setTimeout(r, 300));
        const body = await (await fetch("http://localhost:" + PORT + "/messages")).json();
        assert.strictEqual(body.messages.length, 5, "expected cap of 5, got " + body.messages.length);
        const names = body.messages.map(m => m.message);
        assert.ok(names[names.length - 1].includes("mini"), "newest entry missing");
    }
    finally {
        mini.child.kill("SIGTERM");
    }
});

test("rooms broadcast coalesced: 5 joins in one tick -> few rooms events", async () => {
    const watcher = connect(server);
    await nextEvent(watcher, "init");
    let events = 0;
    watcher.on("rooms", () => events++);

    const alice = await namedClient(server, "coal-a");
    /* fire 5 joins without awaiting acks between them */
    const joins = [];
    for(let i = 0; i < 5; i++) joins.push(ack(alice, "join room", "#coal" + i, OPENROOMHASH));
    await Promise.all(joins);
    await new Promise(r => setTimeout(r, 400));

    assert.ok(events <= 3, "expected <=3 rooms events for 5 joins, got " + events);
    assert.ok(events >= 1, "expected at least one rooms event");
    alice.close();
    watcher.close();
});

/* --- task 15: wave 5 room KDF + history auth --- */

/* room info with a timeout guard: red = no handler, cb never fires */
function roomInfo (socket, room, timeoutMs = 2000) {
    return new Promise(resolve => {
        const timer = setTimeout(() => resolve(null), timeoutMs);
        socket.emit("room info", room, r => { clearTimeout(timer); resolve(r); });
    });
}

test("room info: known room yields its salt, unknown yields null, junk doesn't crash (B-6/B-18)", async () => {
    const alice = await namedClient(server, "ri-a");
    /* creator join WITHOUT salt — server must generate one (criterion 8) */
    const joined = await ack(alice, "join room", "#infroom", OPENROOMHASH);
    assert.strictEqual(joined.success, true);

    const known = await roomInfo(alice, "#infroom");
    assert.ok(known && typeof known.salt === "string" && /^[0-9a-f]{32}$/.test(known.salt),
        "known room salt missing: " + JSON.stringify(known));

    const unknown = await roomInfo(alice, "#never-joined-anywhere");
    assert.ok(unknown && unknown.salt === null, "unknown room should yield null salt: " + JSON.stringify(unknown));

    const junk = await roomInfo(alice, 42);
    assert.ok(junk && junk.salt === null, "non-string room should not crash: " + JSON.stringify(junk));
    alice.close();
});

test("B-17: /messages/:room requires the room hash", async () => {
    const alice = await namedClient(server, "ha-a");
    await ack(alice, "join room", "#histauth", OPENROOMHASH);

    const noHash = await fetch(server.base + "/messages/histauth");
    assert.strictEqual(noHash.status, 404, "unauthenticated read returned " + noHash.status);

    const wrongHash = await fetch(server.base + "/messages/histauth?hash=" + sha256hex("wrong"));
    assert.strictEqual(wrongHash.status, 404, "wrong hash returned " + wrongHash.status);

    const rightHash = await fetch(server.base + "/messages/histauth?hash=" + OPENROOMHASH);
    assert.strictEqual(rightHash.status, 200, "correct hash returned " + rightHash.status);
    const body = await rightHash.json();
    assert.ok(Array.isArray(body.messages));
    alice.close();
});

test("B-21: room message from a non-member with the correct hash is dropped", async () => {
    const alice = await namedClient(server, "mem-a");
    await ack(alice, "join room", "#memroom", OPENROOMHASH);
    const bob = await namedClient(server, "mem-b"); /* named, NOT in the room */

    const aliceGets = waitForMessage(alice, m => m.message === "injected", 1200)
        .then(() => true).catch(() => false);
    bob.emit("message", { type: 2, recipient: "#memroom", message: "injected", messageid: "inj-1", hash: OPENROOMHASH });
    assert.strictEqual(await aliceGets, false, "non-member injection delivered");

    /* the same sender as a member: delivered */
    await ack(bob, "join room", "#memroom", OPENROOMHASH);
    const aliceGets2 = waitForMessage(alice, m => m.message === "member-post");
    bob.emit("message", { type: 2, recipient: "#memroom", message: "member-post", messageid: "inj-2", hash: OPENROOMHASH });
    assert.ok(await aliceGets2, "member post dropped");
    alice.close();
    bob.close();
});

test("B-22: room history capped (mini-server, MECHAT_MAX_ROOM_HISTORY=5)", async () => {
    const { spawn } = require("child_process");
    const io = require("socket.io-client");
    const path = require("path");
    const PORT = 6782;

    const mini = await new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ["app/server.js"], {
            cwd: path.join(__dirname, ".."),
            env: { ...process.env, NODE_CONFIG: JSON.stringify({ env: "test", port: PORT }), MECHAT_MAX_ROOM_HISTORY: "5" },
            stdio: ["ignore", "pipe", "pipe"]
        });
        let out = "";
        child.stdout.on("data", d => {
            out += d;
            if(out.includes("Express server started")) resolve({ child });
        });
        child.stderr.on("data", d => out += d);
        setTimeout(() => reject(new Error("mini server timeout: " + out)), 10000);
    });

    try {
        const s = io("http://localhost:" + PORT, { reconnection: false });
        await new Promise(r => s.once("init", r));
        await new Promise(r => s.emit("set name", "cap-a", r));
        await new Promise(r => s.emit("join room", "#caproom", OPENROOMHASH, r));

        /* 12 accepted messages: burst of 10, then pace for the 5/s refill */
        for(let i = 0; i < 12; i++) {
            if(i === 10) await new Promise(r => setTimeout(r, 700));
            s.emit("message", { type: 2, recipient: "#caproom", message: "c" + i, messageid: "cap-" + i, hash: OPENROOMHASH });
        }
        await new Promise(r => setTimeout(r, 400));

        const res = await fetch("http://localhost:" + PORT + "/messages/caproom?hash=" + OPENROOMHASH);
        assert.strictEqual(res.status, 200);
        const body = await res.json();
        assert.strictEqual(body.messages.length, 5, "expected cap of 5, got " + body.messages.length);
        const msgs = body.messages.map(m => m.message);
        assert.strictEqual(msgs[4], "c11", "newest missing: " + JSON.stringify(msgs));
        assert.strictEqual(msgs[0], "c7", "oldest kept should be c7: " + JSON.stringify(msgs));
        s.close();
    }
    finally {
        mini.child.kill("SIGTERM");
    }
});
test("B-24: self-DM delivered exactly once", async () => {
    const alice = await namedClient(server, "selfie-a");

    let delivered = 0;
    alice.on("message", m => { if(/^self-echo/.test(m.message)) delivered++; });
    alice.emit("message", { type: 1, recipient: "selfie-a", message: "self-echo", messageid: "self-1" });
    await new Promise(r => setTimeout(r, 500));

    assert.strictEqual(delivered, 1, "self-DM delivered " + delivered + " time(s), expected 1");
    alice.close();
});

test("B-15: multibyte message within 16384 bytes passes the server cap", async () => {
    const alice = await namedClient(server, "b15-a");
    const bob = await namedClient(server, "b15-b");

    /* 4000 CJK chars = 12000 UTF-8 bytes -> 24068 hex: over the old
       16384 cap, under the new 32836 */
    const bobGets = waitForMessage(bob, m => m.messageid === "b15-1", 3000);
    alice.emit("message", { type: 1, recipient: "b15-b", message: "云".repeat(4000), messageid: "b15-1" });
    const delivered = await bobGets.catch(() => null);
    assert.ok(delivered, "multibyte message rejected at the server cap");
    assert.strictEqual(delivered.message, "云".repeat(4000));
    alice.close();
    bob.close();
});

/* --- task 16: security sprinkle round 2 (defensive hardening) --- */

test("V-1: room message with non-string hash (0, null, {}) is dropped, valid still delivered", async () => {
    const alice = await namedClient(server, "v1-a");
    await ack(alice, "join room", "#v1room", OPENROOMHASH);
    const bob = await namedClient(server, "v1-b");
    await ack(bob, "join room", "#v1room", OPENROOMHASH);

    const anyDropped = waitForMessage(bob,
        m => m.message === "v1-0" || m.message === "v1-null" || m.message === "v1-obj", 1200)
        .then(() => true).catch(() => false);
    alice.emit("message", { type: 2, recipient: "#v1room", message: "v1-0", messageid: "v1-0", hash: 0 });
    alice.emit("message", { type: 2, recipient: "#v1room", message: "v1-null", messageid: "v1-null", hash: null });
    alice.emit("message", { type: 2, recipient: "#v1room", message: "v1-obj", messageid: "v1-obj", hash: {} });
    assert.strictEqual(await anyDropped, false, "non-string hash delivered to the room");

    /* regression: a string hash still posts on the same room */
    const ok = waitForMessage(bob, m => m.message === "v1-ok");
    alice.emit("message", { type: 2, recipient: "#v1room", message: "v1-ok", messageid: "v1-ok", hash: OPENROOMHASH });
    assert.ok(await ok, "valid room message dropped after the V-1 guard");

    /* regression: DMs carry no hash at all — the guard is room-scoped */
    const dm = waitForMessage(bob, m => m.message === "v1-dm");
    alice.emit("message", { type: 1, recipient: "v1-b", message: "v1-dm", messageid: "v1-dm" });
    assert.ok(await dm, "hash-less DM dropped by the V-1 guard");

    alice.close();
    bob.close();
});

test("V-3: room join cap rejects joins beyond MAX_ROOMS (mini-server, MECHAT_MAX_ROOMS=3)", async () => {
    /* 100 real joins are undrivable: the room bucket is 10 burst / 1 per 6s.
       Same precedent as B-22 — env-override the cap and drive it. */
    const { spawn } = require("child_process");
    const io = require("socket.io-client");
    const path = require("path");
    const PORT = 6783;

    const mini = await new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ["app/server.js"], {
            cwd: path.join(__dirname, ".."),
            env: { ...process.env, NODE_CONFIG: JSON.stringify({ env: "test", port: PORT }), MECHAT_MAX_ROOMS: "3" },
            stdio: ["ignore", "pipe", "pipe"]
        });
        let out = "";
        child.stdout.on("data", d => {
            out += d;
            if(out.includes("Express server started")) resolve({ child });
        });
        child.stderr.on("data", d => out += d);
        setTimeout(() => reject(new Error("mini server timeout: " + out)), 10000);
    });

    try {
        const s = io("http://localhost:" + PORT, { reconnection: false });
        await new Promise(r => s.once("init", r));
        await new Promise(r => s.emit("set name", "v3-a", r));

        let ok = 0, capped = 0;
        for(let i = 0; i < 6; i++) {
            const result = await new Promise(r => s.emit("join room", "#v3" + i, OPENROOMHASH, r));
            if(result.success) ok++;
            else if(/too many rooms joined/.test(result.message.message)) capped++;
        }
        assert.strictEqual(ok, 3, "expected 3 joins under a cap of 3, got " + ok);
        assert.strictEqual(capped, 3, "expected 3 cap rejections, got " + capped);
        s.close();
    }
    finally {
        mini.child.kill("SIGTERM");
    }
});

test("V-12: room info rate-limited — 20 rapid probes, only the burst yields the salt", async () => {
    const alice = await namedClient(server, "v12-a");
    const joined = await ack(alice, "join room", "#v12room", OPENROOMHASH);
    assert.strictEqual(joined.success, true);
    const salt = joined.salt;
    assert.ok(salt, "join ack missing the room salt");

    let withSalt = 0, nullSalt = 0;
    for(let i = 0; i < 20; i++) {
        const info = await roomInfo(alice, "#v12room", 1000);
        if(!info) continue;
        if(info.salt === salt) withSalt++;
        else if(info.salt === null) nullSalt++;
    }

    /* 10-burst bucket, 1 token per 6s: the burst passes, the rest get the
       silent-fail shape (identical to "no salt") */
    assert.ok(withSalt >= 10, "expected the full burst to pass, got " + withSalt);
    assert.ok(withSalt <= 11, "expected at most burst(+1 refill) to pass, got " + withSalt);
    assert.strictEqual(withSalt + nullSalt, 20, "a probe got neither salt nor null");
    assert.ok(nullSalt >= 9, "expected most probes rate-limited, got " + nullSalt + " nulls");
    alice.close();
});
