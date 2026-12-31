"use strict";

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { createHash } = require("node:crypto");
const { startServer, connect, ack, nextEvent, namedClient, roomVerifier, validP384PublicKey, OPENROOMSALT, OPENROOMHASH } = require("./harness");

const sha256hex = s => createHash("sha256").update(s).digest("hex");


const mid = s => sha256hex("mid-" + s);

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

test("set pubkey stores a 97-byte P-384 key and appears in users list", async () => {
    const alice = connect(server);
    await nextEvent(alice, "init");
    await ack(alice, "set name", "pubuser");

    const pubKey = validP384PublicKey();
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

    alice.emit("message", { type: 1, recipient: "dm-bob", message: "encrypted-hello", messageid: mid("m1") });

    assert.strictEqual((await bobGets).message, "encrypted-hello");
    assert.strictEqual((await aliceGets).message, "encrypted-hello");
    alice.close();
    bob.close();
});

test("room join: create with password hash, wrong password rejected", async () => {
    const alice = await namedClient(server, "room-alice");
    const pass = "s3cret";

    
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

test("join room rejects malformed (non-64-hex) hashes, creation included", async () => {
    const alice = await namedClient(server, "badhash-alice");
    for(let bad of ["", "deadbeef", "A".repeat(64), "g".repeat(64), "a".repeat(63), "a".repeat(65)]) {
        const r = await ack(alice, "join room", "#badhash-" + bad.length + "-" + (bad === "" ? "empty" : bad.slice(0, 4)), bad);
        assert.strictEqual(r.success, false, "hash accepted: " + JSON.stringify(bad));
        assert.match(r.message.message, /invalid room hash/);
    }
    /* a well-formed verifier still creates a room */
    const ok = await ack(alice, "join room", "#badhash-ok", OPENROOMHASH);
    assert.strictEqual(ok.success, true);
    alice.close();
});

test("OPENROOMHASH creation normalizes the salt to the fixed open salt", async () => {
    const squatter = await namedClient(server, "openflag-squatter");
    
    const created = await ack(squatter, "join room", "#openflag-salt", OPENROOMHASH, "ffffffffffffffffffffffffffffffff");
    assert.strictEqual(created.success, true);
    assert.strictEqual(created.salt, OPENROOMSALT, "open verifier must bind the fixed salt");
    const info = await ack(squatter, "room info", "#openflag-salt");
    assert.strictEqual(info.salt, OPENROOMSALT);
    /* and an honest second joiner (verifier only, like the client) gets in */
    const honest = await namedClient(server, "openflag-honest");
    const joined = await ack(honest, "join room", "#openflag-salt", OPENROOMHASH);
    assert.strictEqual(joined.success, true);
    squatter.close();
    honest.close();
});

test("failed joins throttled per room — fresh sockets buy no fresh burst", async () => {
    const creator = await namedClient(server, "failjoin-creator");
    const created = await ack(creator, "join room", "#failjoin", roomVerifier("right-pass", OPENROOMSALT));
    assert.strictEqual(created.success, true);

    
    let replies = 0, limited = 0;
    for(let i = 0; i < 15; i++) {
        const s = await namedClient(server, "failjoin-" + i);
        const r = await ack(s, "join room", "#failjoin", sha256hex("guess-" + i));
        if(/invalid password/.test(r.message.message)) replies++;
        else if(/too many failed joins/.test(r.message.message)) limited++;
        else assert.fail("unexpected reply: " + r.message.message);
        s.close();
    }
    assert.strictEqual(replies, 10, "expected exactly the burst of 10 password-error replies, got " + replies);
    assert.strictEqual(limited, 5, "expected 5 throttled replies, got " + limited);

    creator.close();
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

    
    const bad = await ack(alice, "join room", "#<svg onload=x>", OPENROOMHASH);
    assert.strictEqual(bad.success, false, "markup room name accepted");
    assert.match(bad.message.message, /room name can only contain/);

    /* positive control: the accepted charset actually joins */
    const good = await ack(alice, "join room", "#ok.name-1_2+3", OPENROOMHASH);
    assert.strictEqual(good.success, true, "charset-legal room name rejected");
    alice.close();
});

test("room messages: member broadcast without verifier; non-member rejected", async () => {
    const alice = await namedClient(server, "msg-alice");
    await ack(alice, "join room", "#msgroom", OPENROOMHASH);

    const bob = await namedClient(server, "msg-bob");

    /* non-member: dropped even if it knows the verifier */
    const nonMemberDropped = waitForMessage(alice, m => m.message === "non-member", 1200)
        .then(() => true).catch(() => false);
    bob.emit("message", { type: 2, recipient: "#msgroom", message: "non-member", messageid: mid("nm"), hash: OPENROOMHASH });
    assert.strictEqual(await nonMemberDropped, false, "non-member injection delivered");

    await ack(bob, "join room", "#msgroom", OPENROOMHASH);
    const bobGets = waitForMessage(bob, m => m.sender === "msg-alice" && m.recipient === "#msgroom");
    /* no per-message verifier field on the wire */
    alice.emit("message", { type: 2, recipient: "#msgroom", message: "room-hello", messageid: mid("r1") });
    const delivered = await bobGets;
    assert.strictEqual(delivered.message, "room-hello");
    assert.strictEqual(delivered.hash, undefined, "verifier must not be relayed/stored");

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
    alice.emit("message", { type: 1, recipient: "big-alice", message: "x".repeat(32837), messageid: mid("big1") });
    assert.ok(await rejected);
    alice.close();
});

test("receipt relayed back to original sender", async () => {
    const alice = await namedClient(server, "rc-alice");
    const bob = await namedClient(server, "rc-bob");

    const aliceGetsReceipt = nextEvent(alice, "receipt");
    bob.emit("receipt", { messageid: mid("m9"), sender: "rc-alice", recipient: "rc-bob" });
    const receipt = await aliceGetsReceipt;
    assert.strictEqual(receipt.messageid, mid("m9"));

    alice.close();
    bob.close();
});

test("receipt relay is rate-limited per socket", async () => {
    const alice = await namedClient(server, "rl-rc-a");
    const bob = await namedClient(server, "rl-rc-b");

    let received = 0;
    alice.on("receipt", () => { received++; });
    for(let i = 0; i < 200; i++) {
        bob.emit("receipt", {
            messageid: mid("receipt-burst-" + i),
            sender: "rl-rc-a",
            recipient: "rl-rc-b"
        });
    }
    await new Promise(r => setTimeout(r, 300));
    assert.ok(received >= 15, "expected the bucket burst to relay, got " + received);
    assert.ok(received <= 30, "receipt burst was not throttled: relayed " + received + "/200");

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



test("message flood: burst of 13 -> 10 delivered, overflow rate-limited", async () => {
    const alice = await namedClient(server, "flood-a");
    const bob = await namedClient(server, "flood-b");

    let delivered = 0;
    let limited = 0;
    bob.on("message", m => { if(/^f\d+$/.test(m.message)) delivered++; });
    alice.on("message", m => { if(/sending too fast/.test(m.message)) limited++; });

    for(let i = 0; i < 13; i++) {
        alice.emit("message", { type: 1, recipient: "flood-b", message: "f" + i, messageid: mid("flood-" + i) });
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
    alice.emit("message", { type: 2, recipient: "#orphan", message: "enc", messageid: mid("orph-1"), hash: OPENROOMHASH });
    await got;

    /* both disconnect without /leave — socket.io drops them from the room,
       the disconnect handler must delete the emptied room's history */
    bob.close();
    alice.close();
    await new Promise(r => setTimeout(r, 300));

    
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




function roomInfo (socket, room, timeoutMs = 2000) {
    return new Promise(resolve => {
        const timer = setTimeout(() => resolve(null), timeoutMs);
        socket.emit("room info", room, r => { clearTimeout(timer); resolve(r); });
    });
}

test("room info: known room yields its salt, unknown yields null, junk doesn't crash", async () => {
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

test("/messages/:room requires the room verifier header", async () => {
    const alice = await namedClient(server, "ha-a");
    await ack(alice, "join room", "#histauth", OPENROOMHASH);

    const noHash = await fetch(server.base + "/messages/histauth");
    assert.strictEqual(noHash.status, 404, "unauthenticated read returned " + noHash.status);

    /* verifier in the query string is no longer accepted (avoids log leakage) */
    const queryOnly = await fetch(server.base + "/messages/histauth?hash=" + OPENROOMHASH);
    assert.strictEqual(queryOnly.status, 404, "query-string verifier accepted");

    const wrongHash = await fetch(server.base + "/messages/histauth", { headers: { "X-Mechat-Room-Verifier": sha256hex("wrong") } });
    assert.strictEqual(wrongHash.status, 404, "wrong hash returned " + wrongHash.status);

    const rightHash = await fetch(server.base + "/messages/histauth", { headers: { "X-Mechat-Room-Verifier": OPENROOMHASH } });
    assert.strictEqual(rightHash.status, 200, "correct hash returned " + rightHash.status);
    const body = await rightHash.json();
    assert.ok(Array.isArray(body.messages));
    alice.close();
});

test("room message from a non-member with the correct hash is dropped", async () => {
    const alice = await namedClient(server, "mem-a");
    await ack(alice, "join room", "#memroom", OPENROOMHASH);
    const bob = await namedClient(server, "mem-b"); /* named, NOT in the room */

    const aliceGets = waitForMessage(alice, m => m.message === "injected", 1200)
        .then(() => true).catch(() => false);
    bob.emit("message", { type: 2, recipient: "#memroom", message: "injected", messageid: mid("inj-1"), hash: OPENROOMHASH });
    assert.strictEqual(await aliceGets, false, "non-member injection delivered");

    /* the same sender as a member: delivered */
    await ack(bob, "join room", "#memroom", OPENROOMHASH);
    const aliceGets2 = waitForMessage(alice, m => m.message === "member-post");
    bob.emit("message", { type: 2, recipient: "#memroom", message: "member-post", messageid: mid("inj-2"), hash: OPENROOMHASH });
    assert.ok(await aliceGets2, "member post dropped");
    alice.close();
    bob.close();
});

test("room history capped (mini-server, MECHAT_MAX_ROOM_HISTORY=5)", async () => {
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
            s.emit("message", { type: 2, recipient: "#caproom", message: "c" + i, messageid: mid("cap-" + i), hash: OPENROOMHASH });
        }
        await new Promise(r => setTimeout(r, 400));

        const res = await fetch("http://localhost:" + PORT + "/messages/caproom", { headers: { "X-Mechat-Room-Verifier": OPENROOMHASH } });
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
test("self-DM delivered exactly once", async () => {
    const alice = await namedClient(server, "selfie-a");

    let delivered = 0;
    alice.on("message", m => { if(/^self-echo/.test(m.message)) delivered++; });
    alice.emit("message", { type: 1, recipient: "selfie-a", message: "self-echo", messageid: mid("self-1") });
    await new Promise(r => setTimeout(r, 500));

    assert.strictEqual(delivered, 1, "self-DM delivered " + delivered + " time(s), expected 1");
    alice.close();
});

test("multibyte message within 16384 bytes passes the server cap", async () => {
    const alice = await namedClient(server, "b15-a");
    const bob = await namedClient(server, "b15-b");

    
    const bobGets = waitForMessage(bob, m => m.messageid === mid("b15-1"), 3000);
    alice.emit("message", { type: 1, recipient: "b15-b", message: "云".repeat(4000), messageid: mid("b15-1") });
    const delivered = await bobGets.catch(() => null);
    assert.ok(delivered, "multibyte message rejected at the server cap");
    assert.strictEqual(delivered.message, "云".repeat(4000));
    alice.close();
    bob.close();
});



test("room message hash field is optional/ignored; membership enforced", async () => {
    const alice = await namedClient(server, "v1-a");
    await ack(alice, "join room", "#v1room", OPENROOMHASH);
    const bob = await namedClient(server, "v1-b");
    await ack(bob, "join room", "#v1room", OPENROOMHASH);

    /* members are authenticated by the join handshake, not per-message hash */
    const got = waitForMessage(bob, m => /^v1-(0|null|obj|ok)$/.test(m.message));
    alice.emit("message", { type: 2, recipient: "#v1room", message: "v1-0", messageid: mid("v1-0"), hash: 0 });
    alice.emit("message", { type: 2, recipient: "#v1room", message: "v1-null", messageid: mid("v1-null"), hash: null });
    alice.emit("message", { type: 2, recipient: "#v1room", message: "v1-obj", messageid: mid("v1-obj"), hash: {} });
    alice.emit("message", { type: 2, recipient: "#v1room", message: "v1-ok", messageid: mid("v1-ok") });
    assert.ok(await got, "member room message dropped");

    
    const dm = waitForMessage(bob, m => m.message === "v1-dm");
    alice.emit("message", { type: 1, recipient: "v1-b", message: "v1-dm", messageid: mid("v1-dm") });
    assert.ok(await dm, "hash-less DM dropped by the room-message check");

    alice.close();
    bob.close();
});

test("permanent #general exists empty at boot and is public", async () => {
    const res = await fetch(server.base + "/messages/general", { headers: { "X-Mechat-Room-Verifier": OPENROOMHASH } });
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.ok(Array.isArray(body.messages), "default room history not an array");
    const noHash = await fetch(server.base + "/messages/general");
    assert.strictEqual(noHash.status, 404, "default room history must still require its verifier");

    const socket = connect(server);
    await nextEvent(socket, "init");
    const info = await ack(socket, "room info", "#general");
    assert.strictEqual(info.salt, "0".repeat(32), "default room salt missing");
    socket.close();
});

test("login auto-joins #general; leave/disconnect keeps the room alive", async () => {
    const alice = await namedClient(server, "gen-alice");

    /* already a member without an explicit join room call */
    const selfMsg = waitForMessage(alice, m => m.message === "general-hello");
    alice.emit("message", {
        type: 2, recipient: "#general", message: "general-hello",
        messageid: sha256hex("gen-1"), hash: OPENROOMHASH
    });
    assert.strictEqual((await selfMsg).message, "general-hello");

    /* explicit client join of the auto-joined room still reports success */
    const joined = await ack(alice, "join room", "#general", OPENROOMHASH);
    assert.strictEqual(joined.success, true);
    assert.strictEqual(joined.salt, "0".repeat(32));

    const left = await ack(alice, "leave room", "#general");
    assert.strictEqual(left.success, true);
    const stillThere = await fetch(server.base + "/messages/general", { headers: { "X-Mechat-Room-Verifier": OPENROOMHASH } });
    assert.strictEqual(stillThere.status, 200, "#general vanished after last member left");

    alice.close();
    await new Promise(r => setTimeout(r, 200));
    const afterClose = await fetch(server.base + "/messages/general", { headers: { "X-Mechat-Room-Verifier": OPENROOMHASH } });
    assert.strictEqual(afterClose.status, 200, "#general vanished when empty after disconnect");

    const bob = await namedClient(server, "gen-bob");
    const rejoin = await ack(bob, "join room", "#general", OPENROOMHASH);
    assert.strictEqual(rejoin.success, true);
    const hist = await (await fetch(server.base + "/messages/general", { headers: { "X-Mechat-Room-Verifier": OPENROOMHASH } })).json();
    assert.ok(hist.messages.some(m => m.message === "general-hello"), "default room history was lost");
    bob.close();
});

test("room join cap rejects joins beyond MAX_ROOMS (mini-server, MECHAT_MAX_ROOMS=3)", async () => {
    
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

test("room info rate-limited — 20 rapid requests, only the burst yields the salt", async () => {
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
    assert.strictEqual(withSalt + nullSalt, 20, "a request got neither salt nor null");
    assert.ok(nullSalt >= 9, "expected most requests rate-limited, got " + nullSalt + " nulls");
    alice.close();
});



test("room message relayed and stored with allowlisted fields only", async () => {
    const alice = await namedClient(server, "a2-a");
    await ack(alice, "join room", "#a2room", OPENROOMHASH);
    const bob = await namedClient(server, "a2-b");
    await ack(bob, "join room", "#a2room", OPENROOMHASH);

    const bobGets = waitForMessage(bob, m => m.message === "a2-body");
    alice.emit("message", {
        type: 2, recipient: "#a2room", message: "a2-body", messageid: mid("a2"),
        hash: OPENROOMHASH, evil: "E".repeat(5000), id: "stray", nested: { a: [1] }
    });
    const relayed = await bobGets;
    assert.deepStrictEqual(Object.keys(relayed).sort(), ["message", "messageid", "recipient", "sender", "ts", "type"],
        "relay leaked non-allowlisted fields: " + JSON.stringify(Object.keys(relayed)));

    /* the stored history packet is allowlisted too */
    const dump = await (await fetch(server.base + "/messages/a2room", { headers: { "X-Mechat-Room-Verifier": OPENROOMHASH } })).json();
    const stored = dump.messages.find(m => m.message === "a2-body");
    assert.ok(stored, "stored packet missing");
    assert.deepStrictEqual(Object.keys(stored).sort(), ["message", "messageid", "recipient", "sender", "ts", "type"],
        "history stored non-allowlisted fields: " + JSON.stringify(Object.keys(stored)));

    alice.close();
    bob.close();
});

test("receipt — routing by sent sender, delivered sender stamped, junk dropped", async () => {
    const alice = await namedClient(server, "rs-a");
    const bob = await namedClient(server, "rs-b");

    const aliceGetsReceipt = nextEvent(alice, "receipt");
    bob.emit("receipt", { messageid: mid("rs"), sender: "rs-a", recipient: "rs-b" });
    const receipt = await aliceGetsReceipt;
    assert.strictEqual(receipt.messageid, mid("rs"));
    assert.strictEqual(receipt.sender, "rs-b", "delivered sender should be the server-stamped emitter");

    /* junk receipts: non-hex id, missing recipient, scalar — dropped, alive */
    bob.emit("receipt", { messageid: "ghost", sender: "rs-a", recipient: "rs-b" });
    bob.emit("receipt", { messageid: mid("rs2") });
    bob.emit("receipt", 42);
    await new Promise(r => setTimeout(r, 200));
    const alive = await fetch(server.base + "/messages");
    assert.strictEqual(alive.status, 200, "server died on a junk receipt");

    alice.close();
    bob.close();
});

test("zero-byte file:begin consumes no send slot", async () => {
    const alice = await namedClient(server, "z-a");
    const bob = await namedClient(server, "z-b");

    let capMsg = null;
    alice.on("message", m => { if(m.type === 4 && /concurrent file sends/.test(m.message)) capMsg = m.message; });

    
    for(let i = 0; i < 9; i++) {
        alice.emit("file:begin", { to: "z-b", id: String(i).padStart(64, "0"), size: 0, blob: "00" });
    }
    /* the 10th (filebegin burst = 10) is a real send — must relay, no cap.
       bob also received the 9 zero-byte begins, so filter by id */
    const realId = mid("z");
    const bobGetsBegin = new Promise(resolve => {
        bob.on("file:begin", f => { if(f.id === realId) resolve(f); });
    });
    alice.emit("file:begin", { to: "z-b", id: realId, size: 65536, blob: "00" });
    const begin = await bobGetsBegin;
    assert.strictEqual(begin.id, realId, "real begin not relayed after zero-byte begins");

    await new Promise(r => setTimeout(r, 200));
    assert.strictEqual(capMsg, null, "send slot leaked: " + capMsg);
    alice.close();
    bob.close();
});

test("open room under the verifier constant reports hash:false, password room true", async () => {
    const alice = await namedClient(server, "of-a");

    const roomsP = nextEvent(alice, "rooms");
    await ack(alice, "join room", "#openflag", OPENROOMHASH);
    let rooms = (await roomsP).filter(r => r && r.room === "#openflag");
    assert.strictEqual(rooms[0].hash, false, "PBKDF2-constant open room should report false");

    const roomsP2 = nextEvent(alice, "rooms");
    const pwKey = roomVerifier("pw", OPENROOMSALT);
    await ack(alice, "join room", "#lockflag", pwKey);
    rooms = (await roomsP2).filter(r => r && r.room === "#lockflag");
    assert.strictEqual(rooms[0].hash, true, "password room should report true");

    alice.close();
});
