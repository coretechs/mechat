"use strict";

/* Task 16 — defensive hardening unit tests (V-6 salt validation, V-13 hex
   validation). Loads the REAL client scripts (util.js + crypto.js) in a vm
   context with the same globals the browser bundle provides — sha256 is the
   bundled UMD build, window.crypto a getRandomValues shim. Tests the shipped
   code, not a mirror of it. */

const { test } = require("node:test");
const assert = require("node:assert");
const vm = require("node:vm");
const fs = require("node:fs");
const path = require("node:path");
const nodeCrypto = require("node:crypto");

const ROOT = path.join(__dirname, "..");
const SALT = "0123456789abcdef0123456789abcdef";

/* The browser bundle evaluates client.js+util.js+crypto.js+ui.js in the page
   global scope with curve25519/js-sha256 from thirdparty.js. Reproduce the
   load-time surface that pbkdf2Sha256/hexToByteArr need. */
function loadClient () {
    const sandbox = {
        window: { crypto: { getRandomValues: arr => nodeCrypto.randomFillSync(arr) } },
        curve25519: {},
        sha256: require(path.join(ROOT, "app/js/js-sha256.js")),
        /* task 17 / C-2: strToUTF8Arr/byteArrToUTF8Str use TextEncoder/
           TextDecoder; vm contexts do not carry them by default */
        TextEncoder: TextEncoder,
        TextDecoder: TextDecoder
    };
    vm.createContext(sandbox);
    vm.runInContext(fs.readFileSync(path.join(ROOT, "app/js/util.js"), "utf8"), sandbox);
    vm.runInContext(fs.readFileSync(path.join(ROOT, "app/js/crypto.js"), "utf8"), sandbox);
    return sandbox;
}

test("V-6: pbkdf2Sha256 rejects malformed salt, derives on a valid one", () => {
    const c = loadClient();

    assert.throws(() => c.pbkdf2Sha256("pass", "invalid"), /Invalid salt format/);
    assert.throws(() => c.pbkdf2Sha256("pass", 42), /Invalid salt format/);
    assert.throws(() => c.pbkdf2Sha256("pass", "a".repeat(31)), /Invalid salt format/);
    assert.throws(() => c.pbkdf2Sha256("pass", "g".repeat(32)), /Invalid salt format/);

    /* valid salt still derives — and matches node's PBKDF2 reference, so the
       guard did not perturb the KDF */
    const out = c.pbkdf2Sha256("pass", SALT);
    assert.match(out, /^[0-9a-f]{64}$/);
    assert.strictEqual(out, nodeCrypto.pbkdf2Sync("pass", Buffer.from(SALT, "hex"), 50000, 32, "sha256").toString("hex"));
});

/* Task 17 / A-1: the padXor rewrite must be output-identical — the pad IS
   the counter stream H(id ‖ counter ‖ secret), so a zero plaintext XORs to
   the raw stream; plus a multi-block (16KiB-class) round-trip through the
   real encrypt/decrypt. */
test("A-1: padXor emits the counter pad stream; 16KiB round-trip", () => {
    const c = loadClient();
    const id = "padtest", secret = "s3cret";

    /* zero plaintext -> output === raw pad stream, blocks in order */
    const zeros = new Array(200).fill(0);
    const out = c.padXor(zeros, id, secret);
    let expected = "", counter = 0;
    while(expected.length < 400) {
        expected += nodeCrypto.createHash("sha256").update(id + counter + secret, "utf8").digest("hex");
        counter++;
    }
    assert.deepStrictEqual(Array.from(out), Array.from(Buffer.from(expected.slice(0, 400), "hex")));

    /* the padXor rewrite kept the framing: multibyte 16KiB-class message
       (1024 pad blocks) round-trips exactly */
    const big = "云".repeat(4000);
    const ct = c.encryptMessage(big, "big-1", secret, "target", 2);
    assert.strictEqual(c.decryptMessage(ct, "big-1", secret, "target", 2), big);
});

test("V-13: client hexToByteArr rejects invalid hex, keeps valid paths", () => {
    const c = loadClient();

    assert.throws(() => c.hexToByteArr("abc"), /Invalid hex/);   /* odd length */
    assert.throws(() => c.hexToByteArr("xyz"), /Invalid hex/);   /* non-hex */
    assert.throws(() => c.hexToByteArr("0f0"), /Invalid hex/);   /* odd length, hex chars */
    assert.throws(() => c.hexToByteArr(42), /Invalid hex/);      /* not a string */
    assert.throws(() => c.hexToByteArr("0F"), /Invalid hex/);    /* uppercase */

    /* valid paths unchanged — including the empty-string pad seed padXor
       uses. Array.from: the sandbox array carries the vm realm's prototype,
       which deepStrictEqual rejects against a host array */
    assert.deepStrictEqual(Array.from(c.hexToByteArr("")), []);
    assert.deepStrictEqual(Array.from(c.hexToByteArr("00ff10")), [0, 255, 16]);
    assert.deepStrictEqual(Array.from(c.hexToByteArr(SALT)), [...Buffer.from(SALT, "hex")]);
});

test("C-4: the server shares the client hexToByteArr — single source, no drift", () => {
    /* task 17/18 / C-4: this replaced the old "identical validation" test —
       the two copies are gone; server.js requires js/util.js (the same file
       the bundle concatenates), so the guard cannot drift by construction */
    const serverSrc = fs.readFileSync(path.join(ROOT, "app/server.js"), "utf8");
    assert.ok(/require\("\.\/js\/util\.js"\)/.test(serverSrc), "server.js does not require ./js/util.js");
    assert.ok(!/function hexToByteArr/.test(serverSrc), "server.js still carries its own hexToByteArr copy");
    assert.ok(!/function byteArrToHex/.test(serverSrc), "server.js still carries its own byteArrToHex copy");

    /* the shared module behaves under require (the server path) exactly like
       the vm copy above (the browser path) */
    const shared = require(path.join(ROOT, "app/js/util.js"));
    assert.deepStrictEqual(Array.from(shared.hexToByteArr("")), []);
    assert.deepStrictEqual(Array.from(shared.hexToByteArr("00ff10")), [0, 255, 16]);
    assert.throws(() => shared.hexToByteArr("xyz"), /Invalid hex/);
    assert.throws(() => shared.hexToByteArr(42), /Invalid hex/);
    assert.strictEqual(shared.byteArrToHex([0, 255, 16]), "00ff10");
    assert.match(shared.getFormattedUTCTimestamp(), /^\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2} UTC$/);
});

/* Task 25 / A-1 + task 31: the open-room wire-hash constant. server.js
   hardcodes it (no boot-time KDF) — provenance is that it IS the HKDF
   verifier (deriveRoomKeys().verifier) of ("", fixed salt "0"x32, 50000),
   the value the client derives in crypto.js. Same lesson as the
   curve25519 pin: a constant needs a verifiable origin. */
test("A-1/task31: OPENROOMHASH provenance — server constant = HKDF verifier over the fixed salt", () => {
    const { roomKeys } = require("./harness");
    const serverSrc = fs.readFileSync(path.join(ROOT, "app/server.js"), "utf8");
    const m = serverSrc.match(/OPENROOMHASH = "([0-9a-f]{64})"/);
    assert.ok(m, "OPENROOMHASH constant not found in server.js");
    assert.strictEqual(m[1], roomKeys("", "0".repeat(32)).verifier, "server constant != node HKDF verifier");
    assert.notStrictEqual(m[1], roomKeys("", "0".repeat(32)).encKey, "verifier must differ from the enc key");

    /* the client half: same salt constant, same derivation (crypto.js).
       const declarations live in the vm's global lexical scope, not on the
       sandbox object — read them through the context */
    const c = loadClient();
    const clientSalt = vm.runInContext("OPENROOMSALT", c);
    assert.strictEqual(clientSalt, "0".repeat(32), "client OPENROOMSALT drifted");
    const derived = c.deriveRoomKeys("", clientSalt);
    assert.strictEqual(derived.verifier, m[1], "client verifier != server constant");
    assert.strictEqual(derived.encKey, roomKeys("", clientSalt).encKey, "client enc key != node mirror");
});

test("task 31: deriveRoomKeys splits one PBKDF2 master into independent enc/verifier keys", () => {
    const { roomKeys } = require("./harness");
    const c = loadClient();

    for(let [pass, salt] of [["P@ssw0rd!", SALT], ["", "ab".repeat(16)], ["s3cret", "ff".repeat(16)]]) {
        const client = c.deriveRoomKeys(pass, salt);
        const node = roomKeys(pass, salt);
        assert.strictEqual(client.encKey, node.encKey, "enc key mismatch for " + JSON.stringify(pass));
        assert.strictEqual(client.verifier, node.verifier, "verifier mismatch for " + JSON.stringify(pass));
        assert.match(client.encKey, /^[0-9a-f]{64}$/);
        assert.match(client.verifier, /^[0-9a-f]{64}$/);
        assert.notStrictEqual(client.encKey, client.verifier, "enc key and verifier must be independent");
        /* neither output is the raw PBKDF2 master — the wire value alone
           cannot decrypt, and the master itself is never transmitted */
        assert.notStrictEqual(client.verifier, c.pbkdf2Sha256(pass, salt));
        assert.notStrictEqual(client.encKey, c.pbkdf2Sha256(pass, salt));
    }
    assert.throws(() => c.deriveRoomKeys("pass", "invalid"), /Invalid salt format/);
});
