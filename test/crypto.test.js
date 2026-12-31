"use strict";



const { test } = require("node:test");
const assert = require("node:assert");
const vm = require("node:vm");
const fs = require("node:fs");
const path = require("node:path");
const nodeCrypto = require("node:crypto");

const ROOT = path.join(__dirname, "..");
const SALT = "0123456789abcdef0123456789abcdef";

/* The browser bundle evaluates client.js+util.js+crypto.js+ui.js+files.js+fx.js
   in the page global scope using only native WebCrypto. Reproduce the
   load-time surface used by P-384 and SHA/HMAC/HKDF operations. */
function loadClient () {
    const sandbox = {
        window: { crypto: nodeCrypto.webcrypto },
        
        TextEncoder: TextEncoder,
        TextDecoder: TextDecoder,
        btoa: s => Buffer.from(s, "binary").toString("base64")
    };
    vm.createContext(sandbox);
    vm.runInContext(fs.readFileSync(path.join(ROOT, "app/js/util.js"), "utf8"), sandbox);
    vm.runInContext(fs.readFileSync(path.join(ROOT, "app/js/crypto.js"), "utf8"), sandbox);
    return sandbox;
}

test("pbkdf2Sha256 rejects malformed salt, derives on a valid one", async () => {
    const c = loadClient();

    await assert.rejects(() => c.pbkdf2Sha256("pass", "invalid"), /Invalid salt format/);
    await assert.rejects(() => c.pbkdf2Sha256("pass", 42), /Invalid salt format/);
    await assert.rejects(() => c.pbkdf2Sha256("pass", "a".repeat(31)), /Invalid salt format/);
    await assert.rejects(() => c.pbkdf2Sha256("pass", "g".repeat(32)), /Invalid salt format/);

    /* valid salt still derives — and matches node's PBKDF2 reference, so the
       guard did not perturb the KDF */
    const iterations = vm.runInContext("PBKDF2_ITERATIONS", c);
    assert.ok(iterations >= 600000, "PBKDF2 cost below floor: " + iterations);
    const out = await c.pbkdf2Sha256("pass", SALT);
    assert.match(out, /^[0-9a-f]{64}$/);
    assert.strictEqual(out, nodeCrypto.pbkdf2Sync("pass", Buffer.from(SALT, "hex"), iterations, 32, "sha256").toString("hex"));
});


test("padXor emits the counter pad stream; 16KiB round-trip", async () => {
    const c = loadClient();
    const id = "padtest", secret = "53".repeat(32);

    /* zero plaintext -> output === raw pad stream, blocks in order */
    const zeros = new Array(200).fill(0);
    const out = await c.padXor(zeros, id, secret);
    let expected = "", counter = 0;
    while(expected.length < 400) {
        expected += nodeCrypto.createHash("sha256").update(id + counter + secret, "utf8").digest("hex");
        counter++;
    }
    assert.deepStrictEqual(Array.from(out), Array.from(Buffer.from(expected.slice(0, 400), "hex")));

    
    const big = "云".repeat(4000);
    const ct = await c.encryptMessage(big, "big-1", secret, "target", 2);
    assert.strictEqual(await c.decryptMessage(ct, "big-1", secret, "target", 2), big);
});

test("client hexToByteArr rejects invalid hex, keeps valid paths", () => {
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

test("the server shares the client hexToByteArr — single source, no drift", () => {
    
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


test("OPENROOMHASH derivation — server constant = HKDF verifier over the fixed salt", async () => {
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
    const derived = await c.deriveRoomKeys("", clientSalt);
    assert.strictEqual(derived.verifier, m[1], "client verifier != server constant");
    assert.strictEqual(derived.encKey, roomKeys("", clientSalt).encKey, "client enc key != node mirror");
});

test("deriveRoomKeys splits one PBKDF2 master into independent enc/verifier keys", async () => {
    const { roomKeys } = require("./harness");
    const c = loadClient();
    const iterations = vm.runInContext("PBKDF2_ITERATIONS", c);

    for(let [pass, salt] of [["P@ssw0rd!", SALT], ["", "ab".repeat(16)], ["s3cret", "ff".repeat(16)]]) {
        const client = await c.deriveRoomKeys(pass, salt);
        const node = roomKeys(pass, salt);
        assert.strictEqual(client.encKey, node.encKey, "enc key mismatch for " + JSON.stringify(pass));
        assert.strictEqual(client.verifier, node.verifier, "verifier mismatch for " + JSON.stringify(pass));
        assert.match(client.encKey, /^[0-9a-f]{64}$/);
        assert.match(client.verifier, /^[0-9a-f]{64}$/);
        assert.notStrictEqual(client.encKey, client.verifier, "enc key and verifier must be independent");
        /* neither output is the raw PBKDF2 master — the wire value alone
           cannot decrypt, and the master itself is never transmitted */
        const master = nodeCrypto.pbkdf2Sync(pass, Buffer.from(salt, "hex"), iterations, 32, "sha256").toString("hex");
        assert.notStrictEqual(client.verifier, master);
        assert.notStrictEqual(client.encKey, master);
    }
    await assert.rejects(() => c.deriveRoomKeys("pass", "invalid"), /Invalid salt format/);
});

test("concurrent native message IDs are unique and preserve the chained hash scheme", async () => {
    const c = loadClient();
    const ids = await Promise.all(Array.from({ length: 32 }, () => vm.runInContext("getMessageId()", c)));
    assert.strictEqual(new Set(ids).size, ids.length);
    assert.ok(ids.every(id => /^[0-9a-f]{64}$/.test(id)));
    const next = await vm.runInContext("getMessageId()", c);
    assert.notStrictEqual(next, ids[ids.length - 1]);
});


test("native SHA-256, HMAC, and HKDF preserve exact UTF-8/byte behavior", async () => {
    const c = loadClient();
    const text = "héllo → ✓ 云";
    assert.strictEqual(await c.sha256Hex(text), nodeCrypto.createHash("sha256").update(text, "utf8").digest("hex"));
    assert.strictEqual(await c.hmacSha256Hex("key", text), nodeCrypto.createHmac("sha256", "key").update(text, "utf8").digest("hex"));
    const ikm = new TextEncoder().encode(text);
    const nativeHkdf = await c.hkdfSha256(ikm, "test-context");
    const prk = nodeCrypto.createHmac("sha256", "").update(ikm).digest();
    const expected = nodeCrypto.createHmac("sha256", prk).update("test-context\x01").digest();
    assert.deepStrictEqual(Array.from(nativeHkdf), Array.from(expected));
    assert.strictEqual(await c.hmacSha256Hex(ikm, new Uint8Array([0, 1, 255])),
        nodeCrypto.createHmac("sha256", ikm).update(Buffer.from([0, 1, 255])).digest("hex"));
    const view = new DataView(Uint8Array.from([9, 0, 1, 255, 8]).buffer, 1, 3);
    assert.strictEqual(await c.sha256Hex(view), nodeCrypto.createHash("sha256").update(Buffer.from([0, 1, 255])).digest("hex"));
    assert.strictEqual(await c.hmacSha256Hex(new Uint8Array(), "empty-key"),
        nodeCrypto.createHmac("sha256", "").update("empty-key").digest("hex"));
});


test("message crypto uses independent enc/MAC subkeys and binds sender+timestamp", async () => {
    const c = loadClient();
    const secret = "a1".repeat(32);
    const keys = await c.contextKeys(secret);
    assert.notStrictEqual(keys.msgEnc, keys.msgMac, "enc and MAC subkeys must differ");
    assert.notStrictEqual(keys.msgEnc, secret, "message key must be domain-separated");
    assert.notStrictEqual(keys.msgEnc, keys.fileChunkEnc, "message and file keys must differ");

    const id = "a".repeat(64), ctx = { sender: "alice", ts: "01-Jan-2026 00:00:00 UTC" };
    const ct = await c.encryptMessage("hello", id, secret, "#room", 2, ctx);
    const expectedPrk = nodeCrypto.createHmac("sha256", "").update(Buffer.from(secret, "utf8")).digest();
    const expectedEnc = nodeCrypto.createHmac("sha256", expectedPrk).update("mechat-msg-enc-v3\x01").digest("hex");
    let pad = "", counter = 0;
    const plain = Buffer.concat([Buffer.from([0, 5]), Buffer.from("hello")]);
    while(Buffer.from(pad, "hex").length < plain.length) pad += nodeCrypto.createHash("sha256").update(id + counter++ + expectedEnc).digest("hex");
    const padBytes = Buffer.from(pad, "hex"), body = Buffer.from(plain.map((b, i) => b ^ padBytes[i]));
    const expectedMacKey = nodeCrypto.createHmac("sha256", expectedPrk).update("mechat-msg-mac-v3\x01").digest("hex");
    const expectedCt = body.toString("hex") + nodeCrypto.createHmac("sha256", expectedMacKey)
        .update(`mechat-msg-v3|#room|2|${id}|alice|${ctx.ts}|${body.toString("hex")}`).digest("hex");
    assert.strictEqual(ct, expectedCt, "native ciphertext differs from independent Node vector");
    assert.strictEqual(await c.decryptMessage(ct, id, secret, "#room", 2, ctx), "hello");
    /* tampering with sender, timestamp, recipient, or type must fail MAC */
    for(const bad of [
        [{ sender: "mallory", ts: ctx.ts }, "#room", 2],
        [{ sender: "alice", ts: "02-Jan-2026 00:00:00 UTC" }, "#room", 2],
        [ctx, "#other", 2],
        [ctx, "#room", 3]
    ]) {
        await assert.rejects(() => c.decryptMessage(ct, id, secret, bad[1], bad[2], bad[0]), /authentication failed/);
    }
    /* a different secret (verifier) cannot decrypt */
    await assert.rejects(() => c.decryptMessage(ct, id, keys.msgMac, "#room", 2, ctx), /authentication failed/);
});


test("shared secrets must be canonical 64-hex strings, not inherited objects", async () => {
    const c = loadClient();
    for(const secret of [Object.prototype, Object, "s3cret", "A".repeat(64), "a".repeat(63), "g".repeat(64), null, undefined]) {
        await assert.rejects(() => c.contextKeys(secret), /Invalid shared secret/);
    }
    await assert.doesNotReject(() => c.contextKeys("a".repeat(64)));
    assert.strictEqual((await c.fingerprint(Array.from(Buffer.alloc(32, 1)))).length, 32);
});


test("P-384 identities use native WebCrypto, symmetric HKDF, and strict public-key validation", async () => {
    const c = loadClient();
    const keyA = await c.generateKeys(), keyB = await c.generateKeys();
    assert.strictEqual(keyA.p.length, 97);
    assert.strictEqual(keyA.p[0], 4);
    assert.strictEqual(keyA.k.crv, "P-384");

    assert.strictEqual(await c.validIdentityKeys(keyA), true);
    const mismatched = { ...keyA, p: keyB.p };
    assert.strictEqual(await c.validIdentityKeys(mismatched), false);
    assert.strictEqual(await c.validIdentityKeys({ ...keyA, k: { ...keyA.k, d: "invalid" } }), false);

    const ab = await c.getSharedSecret(keyA.k, keyB.p);
    const ba = await c.getSharedSecret(keyB.k, keyA.p);
    assert.match(ab, /^[0-9a-f]{64}$/);
    assert.strictEqual(ab, ba, "valid ECDH secret must be symmetric");

    const privateKey = nodeCrypto.createPrivateKey({
        key: { ...keyA.k, key_ops: ["deriveBits"], ext: true }, format: "jwk"
    });
    const publicKey = nodeCrypto.createPublicKey({
        key: { ...keyB.k, d: undefined, key_ops: [], ext: true }, format: "jwk"
    });
    const z = nodeCrypto.diffieHellman({ privateKey, publicKey });
    const prk = nodeCrypto.createHmac("sha256", "").update(z).digest();
    const expected = nodeCrypto.createHash("sha256").update(
        nodeCrypto.createHmac("sha256", prk).update("mechat-dm-p384-v1\x01").digest()
    ).digest("hex");
    assert.strictEqual(ab, expected, "client KDF differs from Node P-384 reference");

    for(const pubKey of [
        Array(97).fill(0), [4, ...Array(96).fill(0)],
        keyA.p.slice(0, -1), [...keyA.p, 0],
        [3, ...keyA.p.slice(1)], [2, ...keyA.p.slice(1)]
    ]) {
        await assert.rejects(() => c.getSharedSecret(keyA.k, pubKey), /Invalid public key|OperationError|DataError/);
    }
    await assert.rejects(() => c.getSharedSecret(keyA.k, [1, 2, 3]), /Invalid public key/);
});
