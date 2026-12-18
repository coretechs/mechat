"use strict";

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { startServer } = require("./harness");

let server;

before(async () => { server = await startServer(); });
after(() => server.stop());

test("GET / returns the app HTML", async () => {
    const res = await fetch(server.base + "/");
    assert.strictEqual(res.status, 200);
    const html = await res.text();
    assert.match(html, /mechat\.io chat server/);
    assert.match(html, /socket\.io\.js/);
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
    /* bundle = client.js + util.js + crypto.js + ui.js */
    assert.match(js, /function processMessage/);
    assert.match(js, /encryptMessage/);
    assert.match(js, /createServerTab/);
});

test("GET /js/thirdparty.js returns curve25519 + sha256", async () => {
    const res = await fetch(server.base + "/js/thirdparty.js");
    assert.strictEqual(res.status, 200);
    const js = await res.text();
    assert.ok(js.length > 1000);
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