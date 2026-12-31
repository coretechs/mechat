"use strict";



const { spawn } = require("child_process");
const path = require("path");
const { test, before, after, beforeEach } = require("node:test");
const assert = require("node:assert");
const nodeCrypto = require("node:crypto");
const { io } = require("socket.io-client");
const { validP384PublicKey } = require("./harness");

const sha256hex = s => nodeCrypto.createHash("sha256").update(s).digest("hex");
const sha256hmac = (key, msg) => nodeCrypto.createHmac("sha256", key).update(msg).digest("hex");

const ROOT = path.join(__dirname, "..");
/* 6593: away from the 6551-6553 / 6581 / 6771-6787 test cluster (and the
   undici bad-port list) — a stray listener on a cluster port would collide
   silently under node --test's parallel file runs */
const PORT = 6593;
const BASE = "http://localhost:" + PORT;
const CHUNK = 65536;
const MAX_FILE_BYTES = 128 * 1024 * 1024;

let server, bob;
const closers = [];

const idHex = n => sha256hex("id-seed-" + n); /* 64 hex chars */

function hexToBytes (hex) {
    const a = [];
    for(let i = 0; i < hex.length; i += 2) a.push(parseInt(hex.slice(i, i + 2), 16));
    return a;
}
function bytesToHex (a) { return a.map(b => (b < 16 ? "0" : "") + b.toString(16)).join(""); }

/* node-side mirror of the files.js cipher: pad stream with file offsets,
   push-based, per-chunk MAC — chunk seq s pads from s*CHUNK */
function filePad (fileId, tag, secret, start, end) {
    let out = [], counter = start / 32;
    while(out.length < end - start) {
        const block = sha256hex(fileId + tag + counter + secret);
        for(let i = 0; i < block.length; i += 2) out.push(parseInt(block.slice(i, i + 2), 16));
        counter++;
    }
    return out;
}
function fileEncrypt (bytes, fileId, tag, ctx, secret, start) {
    const pad = filePad(fileId, tag, secret, start, start + bytes.length);
    const ct = bytes.map((b, i) => b ^ pad[i]);
    return bytesToHex(ct) + sha256hmac(secret, ctx + bytesToHex(ct));
}
const chunkCtx = (from, to, id, seq) => from + "|file-chunk|" + to + "|" + id + "|" + seq + "|";
const metaCtx = (from, to, id) => from + "|file-meta|" + to + "|" + id + "|";
const encryptChunk = (bytes, id, seq, from, to, secret) => fileEncrypt(bytes, id, "chunk", chunkCtx(from, to, id, seq), secret, seq * CHUNK);
const encryptMeta = (name, id, from, to, secret) => {
    const nb = [...Buffer.from(name, "utf8")];
    return fileEncrypt([].concat([(nb.length >> 8) & 255, nb.length & 255], nb), id, "meta", metaCtx(from, to, id), secret, 0);
};

function connect (name) {
    return new Promise((res, rej) => {
        const s = io(BASE, { transports: ["websocket"] });
        s.fileEvents = { begin: [], chunk: [], ack: [], cancel: [], msg: [] };
        s.on("file:begin", f => s.fileEvents.begin.push(f));
        s.on("file:chunk", f => s.fileEvents.chunk.push(f));
        s.on("file:ack", f => s.fileEvents.ack.push(f));
        s.on("file:cancel", f => s.fileEvents.cancel.push(f));
        s.on("message", m => s.fileEvents.msg.push(m));
        const done = () => {
            s.emit("set name", name, r => {
                if(!r.success) return rej(new Error("set name failed: " + JSON.stringify(r)));
                s.emit("set pubkey", validP384PublicKey(), r2 => {
                    if(!r2.success) return rej(new Error("set pubkey failed"));
                    res(s);
                });
            });
        };
        s.on("init", done);
        setTimeout(() => rej(new Error("connect timeout " + name)), 5000);
    });
}

async function sender (tag) {
    const s = await connect("ft-" + tag);
    closers.push(s);
    await settle();
    return s;
}

const wait = ms => new Promise(r => setTimeout(r, ms));
const settle = async () => { await wait(300); };

const reset = s => { s.fileEvents = { begin: [], chunk: [], ack: [], cancel: [], msg: [] }; };

before(async () => {
    server = spawn(process.execPath, ["app/server.js"], {
        cwd: ROOT,
        env: { ...process.env, NODE_CONFIG: JSON.stringify({ env: "test", port: PORT }) },
        stdio: ["ignore", "pipe", "pipe"]
    });
    let srvOut = "";
    server.stdout.on("data", d => srvOut += d);
    server.stderr.on("data", d => srvOut += d);
    await new Promise((res, rej) => {
        const t = setTimeout(() => rej(new Error("start timeout: " + srvOut)), 10000);
        const iv = setInterval(() => { if(srvOut.includes("Express server started")) { clearTimeout(t); clearInterval(iv); res(); } }, 50);
    });
    bob = await connect("ft-bob");
    await settle();
});

after(() => {
    for(const s of closers) s.close();
    bob.close();
    server.kill();
});

beforeEach(() => { reset(bob); });

test("begin relays with from-stamp and intact envelope", async () => {
    const a = await sender("b1"), id = idHex("b1"), secret = "s3cret";
    const blob = encryptMeta("hi.bin", id, "ft-b1", "ft-bob", secret);

    a.emit("file:begin", { to: "ft-bob", id, size: 5, blob: blob });
    await settle();
    assert.strictEqual(bob.fileEvents.begin.length, 1);
    assert.strictEqual(bob.fileEvents.begin[0].from, "ft-b1");
    assert.strictEqual(bob.fileEvents.begin[0].id, id);
    assert.strictEqual(bob.fileEvents.begin[0].size, 5);
    assert.strictEqual(bob.fileEvents.begin[0].blob, blob);
});

test("begin guards: garbage is dropped, not fatal", async () => {
    const a = await sender("b2"), id = idHex("b2");
    const blob = encryptMeta("A", id, "ft-b2", "ft-bob", "s");
    a.emit("file:begin", null);
    a.emit("file:begin", "scalar");
    a.emit("file:begin", {});
    a.emit("file:begin", { to: 5, id, size: 1, blob });              /* to not string */
    a.emit("file:begin", { to: "", id, size: 1, blob });             /* empty to */
    a.emit("file:begin", { to: "ft-bob", id: "ABC", size: 1, blob });   /* bad id */
    a.emit("file:begin", { to: "ft-bob", id: idHex("b2").toUpperCase(), size: 1, blob });
    a.emit("file:begin", { to: "ft-bob", id, size: -1, blob });
    a.emit("file:begin", { to: "ft-bob", id, size: 1.5, blob });
    a.emit("file:begin", { to: "ft-bob", id, size: MAX_FILE_BYTES + 1, blob }); /* over 128MiB */
    a.emit("file:begin", { to: "ft-bob", id, size: "5", blob });
    a.emit("file:begin", { to: "ft-bob", id, size: 1, blob: "abc" });   /* odd hex */
    a.emit("file:begin", { to: "ft-bob", id, size: 1, blob: "z".repeat(70) }); /* non-hex */
    a.emit("file:begin", { to: "nobody", id: idHex("b2x"), size: 1, blob }); /* unknown recipient */
    await settle();
    assert.strictEqual(bob.fileEvents.begin.length, 0, "no begin should have been relayed");
    /* server alive: a good begin still works */
    a.emit("file:begin", { to: "ft-bob", id: idHex("b2ok"), size: 1, blob });
    await settle();
    assert.strictEqual(bob.fileEvents.begin.length, 1);
});

test("begin exactly at 128MiB is accepted", async () => {
    const a = await sender("b3"), id = idHex("b3");
    const blob = encryptMeta("big.bin", id, "ft-b3", "ft-bob", "s");
    a.emit("file:begin", { to: "ft-bob", id, size: MAX_FILE_BYTES, blob });
    await settle();
    assert.strictEqual(bob.fileEvents.begin.length, 1);
    assert.strictEqual(bob.fileEvents.begin[0].size, MAX_FILE_BYTES);
});

test("chunk relay: in-order, from-stamped, strict seq, state cleared on completion", async () => {
    const a = await sender("c1"), id = idHex("c1"), secret = "cs";
    a.emit("file:begin", { to: "ft-bob", id, size: 3 * CHUNK, blob: encryptMeta("f.bin", id, "ft-c1", "ft-bob", secret) });
    await settle();

    const mk = seq => encryptChunk(new Array(100).fill(seq & 255), id, seq, "ft-c1", "ft-bob", secret);

    a.emit("file:chunk", { to: "ft-bob", id, seq: 1, ct: mk(1) }); /* out of order first */
    a.emit("file:chunk", { to: "ft-bob", id, seq: 0, ct: mk(0) });
    await settle();
    assert.strictEqual(bob.fileEvents.chunk.length, 1, "seq 1 before 0 is dropped");
    assert.strictEqual(bob.fileEvents.chunk[0].seq, 0);
    assert.strictEqual(bob.fileEvents.chunk[0].from, "ft-c1");

    a.emit("file:chunk", { to: "ft-bob", id, seq: 1, ct: mk(1) });
    a.emit("file:chunk", { to: "ft-bob", id, seq: 2, ct: mk(2) });
    await settle();
    assert.deepStrictEqual(bob.fileEvents.chunk.map(c => c.seq), [0, 1, 2]);

    /* transfer complete: state entry gone — a further chunk for the id is dropped */
    a.emit("file:chunk", { to: "ft-bob", id, seq: 3, ct: mk(3) });
    await settle();
    assert.strictEqual(bob.fileEvents.chunk.length, 3);
});

test("chunk guards: unknown id, bad seq, oversized ct", async () => {
    const a = await sender("c2"), id = idHex("c2"), secret = "cs2";
    a.emit("file:begin", { to: "ft-bob", id, size: CHUNK, blob: encryptMeta("f.bin", id, "ft-c2", "ft-bob", secret) });
    await settle();

    a.emit("file:chunk", null);
    a.emit("file:chunk", { to: "ft-bob", id: idHex("nope"), seq: 0, ct: "aa" }); /* no begin */
    a.emit("file:chunk", { to: "ft-bob", id, seq: -1, ct: "aa" });
    a.emit("file:chunk", { to: "ft-bob", id, seq: 1.5, ct: "aa" });
    a.emit("file:chunk", { to: "ft-bob", id, seq: 0, ct: 42 });
    a.emit("file:chunk", { to: "ft-bob", id, seq: 0, ct: "abc" }); /* odd hex */
    a.emit("file:chunk", { to: "ft-bob", id, seq: 0, ct: "a".repeat(2 * CHUNK + 66) }); /* over cap */
    await settle();
    assert.strictEqual(bob.fileEvents.chunk.length, 0);

    /* good chunk after the gauntlet */
    a.emit("file:chunk", { to: "ft-bob", id, seq: 0, ct: encryptChunk(new Array(10).fill(7), id, 0, "ft-c2", "ft-bob", secret) });
    await settle();
    assert.strictEqual(bob.fileEvents.chunk.length, 1);
});

test("ack relays with from-stamp", async () => {
    const id = idHex("a1");
    reset(bob);
    bob.emit("file:ack", { to: "ft-a1x", id, seq: 3 }); /* unknown recipient, dropped */
    const a = await sender("a1x");
    bob.emit("file:ack", { to: "ft-a1x", id, seq: 3 });
    bob.emit("file:ack", { to: "ft-a1x", id, seq: -1 });   /* dropped */
    bob.emit("file:ack", { to: "ft-a1x", id: "x", seq: 0 }); /* dropped */
    await settle();
    assert.strictEqual(a.fileEvents.ack.length, 1);
    assert.strictEqual(a.fileEvents.ack[0].from, "ft-bob");
    assert.strictEqual(a.fileEvents.ack[0].seq, 3);
});

test("concurrent send cap: 8 accepted, 9th rejected with a notice", async () => {
    const a = await sender("cap-a");
    reset(a);
    for(let i = 0; i < 8; i++) {
        a.emit("file:begin", { to: "ft-bob", id: idHex("cap" + i), size: 10 * CHUNK, blob: "aa" });
    }
    await settle();
    assert.strictEqual(bob.fileEvents.begin.length, 8);

    a.emit("file:begin", { to: "ft-bob", id: idHex("cap8"), size: 10 * CHUNK, blob: "aa" });
    await settle();
    assert.strictEqual(bob.fileEvents.begin.length, 8, "9th begin dropped");
    const notice = a.fileEvents.msg.find(m => (m.message || "").includes("concurrent file sends"));
    assert.ok(notice, "sender got the cap notice");
    assert.strictEqual(notice.type, 4);
});

test("disconnect clears in-flight send state", async () => {
    const a3 = await sender("dc-a");
    for(let i = 0; i < 8; i++) {
        a3.emit("file:begin", { to: "ft-bob", id: idHex("dc" + i), size: 10 * CHUNK, blob: "aa" });
    }
    await settle();
    a3.close();
    await settle();
    const a4 = await connect("ft-dc-a");
    closers.push(a4);
    await settle();
    a4.emit("file:begin", { to: "ft-bob", id: idHex("dc-new"), size: CHUNK, blob: "aa" });
    await settle();
    
    const last = bob.fileEvents.begin[bob.fileEvents.begin.length - 1];
    assert.strictEqual(last.id, idHex("dc-new"));
});

test("cancel relays with from-stamp; garbage is dropped", async () => {
    const a = await sender("x1");
    reset(a);
    const id = idHex("x1");

    bob.emit("file:cancel", { to: "ft-x1", id });
    bob.emit("file:cancel", null);
    bob.emit("file:cancel", { to: "ft-x1" });                      /* no id */
    bob.emit("file:cancel", { to: "ft-x1", id: "x", seq: 0 });     /* bad id */
    bob.emit("file:cancel", { to: "nobody-here", id: idHex("x2") }); /* unknown recipient */
    await settle();
    assert.strictEqual(a.fileEvents.cancel.length, 1);
    assert.strictEqual(a.fileEvents.cancel[0].from, "ft-bob");
    assert.strictEqual(a.fileEvents.cancel[0].id, id);
});

test("cancel frees a send slot (cap release)", async () => {
    const a = await sender("x2");
    /* fill the 8-slot cap */
    for(let i = 0; i < 8; i++) {
        a.emit("file:begin", { to: "ft-bob", id: idHex("xc" + i), size: 10 * CHUNK, blob: "aa" });
    }
    await settle();
    assert.strictEqual(bob.fileEvents.begin.length, 8);

    /* 9th is capped… */
    a.emit("file:begin", { to: "ft-bob", id: idHex("xc8"), size: 10 * CHUNK, blob: "aa" });
    await settle();
    assert.strictEqual(bob.fileEvents.begin.length, 8, "9th capped");

    
    a.emit("file:cancel", { to: "ft-bob", id: idHex("xc0") });
    await settle();
    a.emit("file:begin", { to: "ft-bob", id: idHex("xc8"), size: 10 * CHUNK, blob: "aa" });
    await settle();
    assert.strictEqual(bob.fileEvents.begin.length, 9, "begin relayed after cancel freed the slot");
    assert.strictEqual(bob.fileEvents.begin[8].id, idHex("xc8"));
});

test("rate limits: filechunk burst is capped (capacity + small refill)", async () => {
    /* Burst capacity covers two full 128MiB transfers (4096 chunks). Fire
       5000 valid chunks across three begin states to exceed it. */
    const a = await sender("rl-a"),
        ids = [idHex("rl1"), idHex("rl2"), idHex("rl3")];
    for(let i = 0; i < 3; i++) {
        a.emit("file:begin", { to: "ft-bob", id: ids[i], size: 2048 * CHUNK, blob: encryptMeta("f.bin", ids[i], "ft-rl-a", "ft-bob", "rls") });
    }
    await settle();
    reset(bob);

    let sent = 0;
    for(let i = 0; i < 3; i++) {
        const count = i < 2 ? 2048 : 904;
        for(let seq = 0; seq < count; seq++) {
            a.emit("file:chunk", { to: "ft-bob", id: ids[i], seq: seq, ct: "aa" });
            sent++;
        }
    }
    await settle();
    assert.strictEqual(sent, 5000);
    assert.ok(bob.fileEvents.chunk.length <= 4500, "burst capped at capacity + refill window (got " + bob.fileEvents.chunk.length + ")");
    assert.ok(bob.fileEvents.chunk.length >= 4096, "full burst capacity accepted (got " + bob.fileEvents.chunk.length + ")");
    assert.ok(bob.fileEvents.chunk.length < 5000, "overflow dropped (got " + bob.fileEvents.chunk.length + ")");
    assert.deepStrictEqual(bob.fileEvents.chunk.map(c => c.seq), bob.fileEvents.chunk.map((c, i) => i % 2048));
});

test("file:begin resume start continues strict seq from the first unacked chunk", async () => {
    const id = idHex("resume-1"), secret = "resume-secret";
    const a = await sender("resume-a");
    const blob = encryptMeta("resume.bin", id, "ft-resume-a", "ft-bob", secret);
    a.emit("file:begin", { to: "ft-bob", id, size: 4 * CHUNK, blob });
    await settle();
    const mk = seq => encryptChunk(new Array(32).fill(seq & 255), id, seq, "ft-resume-a", "ft-bob", secret);
    a.emit("file:chunk", { to: "ft-bob", id, seq: 0, ct: mk(0) });
    a.emit("file:chunk", { to: "ft-bob", id, seq: 1, ct: mk(1) });
    await settle();
    assert.deepStrictEqual(bob.fileEvents.chunk.map(c => c.seq), [0, 1]);

    /* sender socket drops; a fresh socket resumes under the same name */
    a.close();
    await settle();
    reset(bob);
    const b = await sender("resume-a");
    b.emit("file:begin", { to: "ft-bob", id, size: 4 * CHUNK, blob, start: 2 });
    await settle();
    assert.strictEqual(bob.fileEvents.begin.length, 1);
    assert.strictEqual(bob.fileEvents.begin[0].start, 2);

    b.emit("file:chunk", { to: "ft-bob", id, seq: 1, ct: mk(1) }); /* before resume offset */
    b.emit("file:chunk", { to: "ft-bob", id, seq: 2, ct: mk(2) });
    b.emit("file:chunk", { to: "ft-bob", id, seq: 3, ct: mk(3) });
    await settle();
    assert.deepStrictEqual(bob.fileEvents.chunk.map(c => c.seq), [2, 3]);

    /* malformed resume offsets are rejected */
    reset(bob);
    for(const start of [-1, 1.5, "2", 5]) {
        b.emit("file:begin", { to: "ft-bob", id: idHex("bad-start-" + start), size: 4 * CHUNK, blob, start });
    }
    await settle();
    assert.strictEqual(bob.fileEvents.begin.length, 0);
});

test("file events before choosing a name are dropped without error spam", async () => {
    const anon = io(BASE, { transports: ["websocket"], reconnection: false });
    await new Promise((res, rej) => {
        const t = setTimeout(() => rej(new Error("init timeout")), 5000);
        anon.on("init", () => { clearTimeout(t); res(); });
    });
    const msgs = [];
    anon.on("message", m => msgs.push(m));
    const id = idHex("anon-file");
    for(let seq = 0; seq < 8; seq++) {
        anon.emit("file:chunk", { to: "ft-bob", id, seq, ct: "aa" });
    }
    anon.emit("file:ack", { to: "ft-bob", id, seq: 0 });
    anon.emit("file:cancel", { to: "ft-bob", id });
    await settle();
    assert.strictEqual(msgs.filter(m => /choose a name/.test(m.message || "")).length, 0);
    anon.close();
});