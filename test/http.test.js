"use strict";

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { startServer, OPENROOMHASH } = require("./harness");

let server;

before(async () => { server = await startServer(); });
after(() => server.stop());

test("GET / returns the app HTML", async () => {
    const res = await fetch(server.base + "/");
    assert.strictEqual(res.status, 200);
    const html = await res.text();
    assert.match(html, /mechat\.io chat server/);
    assert.match(html, /socket\.io\.js/);
    assert.match(html, /\/js\/main\.js\?v=[0-9a-f]{12}/);
    assert.match(res.headers.get("cache-control"), /no-store/);
});

test("GET /messages returns JSON", async () => {
    const res = await fetch(server.base + "/messages");
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.ok(Array.isArray(body.messages));
});

test("GET /js/main.js returns bundled client js", async () => {
    const res = await fetch(server.base + "/js/main.js");
    assert.strictEqual(res.status, 200);
    assert.match(res.headers.get("content-type"), /^application\/javascript/);
    const js = await res.text();
    /* bundled client js = client + util + crypto + ui + files + fx */
    assert.match(js, /function processMessage/);
    assert.match(js, /encryptMessage/);
    assert.match(js, /createServerTab/);
});

test("client uses native crypto without a separate library bundle", async () => {
    const res = await fetch(server.base + "/js/unused.js");
    assert.strictEqual(res.status, 404);
    const html = await (await fetch(server.base + "/")).text();
    assert.doesNotMatch(html, /<script src="\/js\/[^"]+"><\/script>\s*<script src="\/socket\.io/);
    const js = await (await fetch(server.base + "/js/main.js")).text();
    assert.doesNotMatch(js, /sha256\.hmac|sha256\.hex/);
});

test("GET /socket.io/socket.io.js serves the socket.io client", async () => {
    const res = await fetch(server.base + "/socket.io/socket.io.js");
    assert.strictEqual(res.status, 200);
    const js = await res.text();
    assert.match(js, /socket\.io/);
});

test("GET /css/app.css returns the stylesheet", async () => {
    const res = await fetch(server.base + "/css/app.css");
    assert.strictEqual(res.status, 200);
    assert.match(res.headers.get("content-type"), /text\/css/);
});

test("GET /favicon.ico returns an icon", async () => {
    const res = await fetch(server.base + "/favicon.ico");
    assert.strictEqual(res.status, 200);
});


test("response headers on HTTP responses, no framework banner", async () => {
    const res = await fetch(server.base + "/");
    assert.match(res.headers.get("content-security-policy"), /default-src 'self'/);
    assert.match(res.headers.get("content-security-policy"), /frame-ancestors 'none'/);
    assert.strictEqual(res.headers.get("x-content-type-options"), "nosniff");
    assert.strictEqual(res.headers.get("x-frame-options"), "DENY");
    assert.strictEqual(res.headers.get("referrer-policy"), "same-origin");
    assert.match(res.headers.get("strict-transport-security") || "", /max-age=\d+/);
    assert.strictEqual(res.headers.get("x-powered-by"), null);
});

test("handshake origin check — evil 403, same/no origin 200", async () => {
    const q = "/socket.io/?EIO=4&transport=polling";
    const evil = await fetch(server.base + q, { headers: { Origin: "http://evil.example" } });
    assert.strictEqual(evil.status, 403, "foreign origin not rejected");
    const same = await fetch(server.base + q, { headers: { Origin: server.base } });
    assert.strictEqual(same.status, 200, "same origin rejected");
    const none = await fetch(server.base + q);
    assert.strictEqual(none.status, 200, "origin-less client rejected");
});

test("/messages/:room per-IP throttle — burst then 429, then refills", async () => {
    const { connect, ack, nextEvent } = require("./harness");

    const socket = connect(server);
    await nextEvent(socket, "init");
    await new Promise(r => socket.emit("set name", "thr-a", r));
    await new Promise(r => socket.emit("join room", "#throttle", OPENROOMHASH, r));

    const codes = [];
    for(let i = 0; i < 30; i++) {
        const res = await fetch(server.base + "/messages/throttle", { headers: { "X-Mechat-Room-Verifier": OPENROOMHASH } });
        codes.push(res.status);
    }
    const ok = codes.filter(c => c === 200).length;
    const limited = codes.filter(c => c === 429).length;
    assert.ok(limited >= 1, "expected 429s in a 30-request burst: " + JSON.stringify(codes));
    assert.ok(ok >= 15 && ok <= 21, "expected ~20 through the cap, got " + ok);

    await new Promise(r => setTimeout(r, 2500)); /* 0.5/s refill ≈ 1 token */
    const after = await fetch(server.base + "/messages/throttle", { headers: { "X-Mechat-Room-Verifier": OPENROOMHASH } });
    assert.strictEqual(after.status, 200, "bucket did not refill");
    socket.close();
});
