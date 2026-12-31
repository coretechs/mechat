"use strict";

const { test, after } = require("node:test");
const assert = require("node:assert");
const { startServer, connect, ack, nextEvent, namedClient, OPENROOMHASH } = require("./harness");
const { io } = require("socket.io-client");

const servers = [];
const clients = [];
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

async function fresh (port, limits) {
    const server = await startServer(port, limits);
    servers.push(server);
    return server;
}

function tracked (socket) {
    clients.push(socket);
    return socket;
}

after(async () => {
    for(const client of clients) client.close();
    for(const server of servers) {
        if(server.child.exitCode === null && server.child.signalCode === null) await server.stop();
    }
});

test("per-IP and global Engine.IO connection caps admit existing sessions and reject excess handshakes", async () => {
    const server = await fresh(6791, { MECHAT_MAX_SOCKETS: "2", MECHAT_MAX_SOCKETS_PER_IP: "1", MECHAT_TRUST_PROXY: "1" });
    const first = tracked(connect(server));
    await nextEvent(first, "init");
    const second = tracked(connect(server));
    const result = await Promise.race([
        nextEvent(second, "connect_error", 3000).then(error => ({ limited: true, error: error.message })),
        nextEvent(second, "init", 3000).then(() => ({ limited: false }))
    ]);
    assert.strictEqual(result.limited, true, "second same-IP connection was admitted: " + JSON.stringify(result));
    assert.ok(first.connected, "limit disconnected the established session");
    await ack(first, "set name", "limit-one");

    /* A different source IP fits the per-IP cap but fills the global cap. */
    const globalFull = tracked(io(server.base, { reconnection: false, extraHeaders: { "X-Forwarded-For": "192.0.2.10" } }));
    await nextEvent(globalFull, "init");
    const third = tracked(io(server.base, { reconnection: false, extraHeaders: { "X-Forwarded-For": "192.0.2.11" } }));
    const globalResult = await Promise.race([
        nextEvent(third, "connect_error", 3000).then(error => ({ limited: true, error: error.message })),
        nextEvent(third, "init", 3000).then(() => ({ limited: false }))
    ]);
    assert.strictEqual(globalResult.limited, true, "third global connection was admitted: " + JSON.stringify(globalResult));
    globalFull.close(); third.close();

    second.close();
    const rejected = await fetch(server.base + "/socket.io/?EIO=4&transport=polling");
    assert.strictEqual(rejected.status, 403);
    first.close();
});

test("global active-room cap preserves existing rooms and permanent #general", async () => {
    const server = await fresh(6792, { MECHAT_MAX_GLOBAL_ROOMS: "3" });
    const alice = tracked(await namedClient(server, "room-cap-a"));
    for(const room of ["#cap-one", "#cap-two"]) {
        const joined = await ack(alice, "join room", room, OPENROOMHASH);
        assert.strictEqual(joined.success, true);
    }
    const full = await ack(alice, "join room", "#cap-three", OPENROOMHASH);
    assert.strictEqual(full.success, false);
    assert.match(full.message.message, /server room limit/);
    const existing = await ack(alice, "join room", "#general", OPENROOMHASH);
    assert.strictEqual(existing.success, true);
    alice.close();
});

test("aggregate history-byte cap evicts oldest entries and pruning releases accounting", async () => {
    /* Each packet costs message UTF-8 length + 160 bytes. Seven appends
       (general + six room messages) evict down to two 260-byte entries. */
    const server = await fresh(6793, { MECHAT_MAX_HISTORY_BYTES: "1040", MECHAT_MAX_ROOM_HISTORY: "100", MECHAT_DEBUG_ROOMS: "1" });
    const alice = tracked(await namedClient(server, "byte-cap-a"));
    await ack(alice, "join room", "#byte-cap", OPENROOMHASH);
    for(let i = 0; i < 6; i++) {
        alice.emit("message", { type: 2, recipient: "#byte-cap", message: String(i) + "x".repeat(99), messageid: String(i).repeat(64) });
    }
    await wait(250);
    const before = await (await fetch(server.base + "/messages/byte-cap", { headers: { "X-Mechat-Room-Verifier": OPENROOMHASH } })).json();
    assert.strictEqual(before.messages.length, 2);
    assert.strictEqual(before.messages[0].message[0], "4");
    assert.strictEqual(before.messages[1].message[0], "5");
    let state = await (await fetch(server.base + "/_debug/state")).json();
    assert.ok(state.historyBytes <= 1040, "aggregate byte counter exceeded cap: " + state.historyBytes);

    await ack(alice, "join room", "#byte-next", OPENROOMHASH);
    alice.emit("message", { type: 2, recipient: "#byte-next", message: "n".repeat(100), messageid: "a".repeat(64) });
    await wait(250);
    const after = await (await fetch(server.base + "/messages/byte-next", { headers: { "X-Mechat-Room-Verifier": OPENROOMHASH } })).json();
    assert.strictEqual(after.messages.length, 1, "history accounting was not released after trimming");
    await ack(alice, "leave room", "#byte-cap");
    alice.emit("message", { type: 2, recipient: "#byte-next", message: "z".repeat(100), messageid: "b".repeat(64) });
    await wait(250);
    const pruned = await (await fetch(server.base + "/messages/byte-next", { headers: { "X-Mechat-Room-Verifier": OPENROOMHASH } })).json();
    assert.strictEqual(pruned.messages.length, 2);
    await ack(alice, "leave room", "#byte-next");
    state = await (await fetch(server.base + "/_debug/state")).json();
    assert.strictEqual(state.historyBytes, 0, "pruning did not release all room-history bytes");
    alice.close();
});

test("aggregate history trimming preserves history in a second active room", async () => {
    const server = await fresh(6795, { MECHAT_MAX_HISTORY_BYTES: "1040", MECHAT_DEBUG_ROOMS: "1" });
    const alice = tracked(await namedClient(server, "fair-history-a"));
    const bob = tracked(await namedClient(server, "fair-history-b"));
    await ack(alice, "join room", "#fair-one", OPENROOMHASH);
    await ack(bob, "join room", "#fair-two", OPENROOMHASH);
    alice.emit("message", { type: 2, recipient: "#fair-one", message: "one", messageid: "1".repeat(64) });
    bob.emit("message", { type: 2, recipient: "#fair-two", message: "two", messageid: "2".repeat(64) });
    await wait(150);
    alice.emit("message", { type: 2, recipient: "#fair-one", message: "x".repeat(300), messageid: "3".repeat(64) });
    await wait(250);
    const second = await (await fetch(server.base + "/messages/fair-two", { headers: { "X-Mechat-Room-Verifier": OPENROOMHASH } })).json();
    assert.ok(second.messages.some(m => m.message === "two"), "busy first room erased second room's history");
    const state = await (await fetch(server.base + "/_debug/state")).json();
    assert.ok(state.historyBytes <= 1040);
    alice.close(); bob.close();
});

test("history limiter retains a global fallback across many source IPs", async () => {
    const server = await fresh(6794, { MECHAT_TRUST_PROXY: "1", MECHAT_MAX_RATE_BUCKETS: "16", MECHAT_DEBUG_ROOMS: "1" });
    const alice = tracked(await namedClient(server, "history-global-a"));
    await ack(alice, "join room", "#global-rl", OPENROOMHASH);
    let ok = 0, limited = 0;
    for(let i = 0; i < 30; i++) {
        const res = await fetch(server.base + "/messages/global-rl", {
            headers: { "X-Mechat-Room-Verifier": OPENROOMHASH, "X-Forwarded-For": "192.0.2." + i }
        });
        if(res.status === 200) ok++;
        if(res.status === 429) limited++;
    }
    assert.ok(ok >= 15 && ok <= 21, "global token bucket bypassed: " + JSON.stringify({ ok, limited }));
    assert.ok(limited >= 1);
    const state = await (await fetch(server.base + "/_debug/state")).json();
    assert.ok(state.historyBuckets <= 16, "history bucket map exceeded hard cap: " + state.historyBuckets);
    alice.close();
});
