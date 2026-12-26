function generateMessageIV () {
    let IV = new Uint8Array(32),
        crypto = window.crypto || window.msCrypto;

    try {
        crypto.getRandomValues(IV);
        return sha256.hex(IV);
    }
    catch(ex) {
        alert(ex);
        throw new Error(ex);
    }
}

function generateKeys () {
    let randomBytes = new Uint8Array(32),
        crypto = window.crypto || window.msCrypto,
        seed = [];

    try {
        crypto.getRandomValues(randomBytes);
        seed = sha256.digest(randomBytes);
        let keys = curve25519.keygen(seed);
        /* sprinkle B-9 / K-4: keep {p, k} — nothing reads the signing
           scalar s (the vendored keygen still computes it; removing the
           computation means patching the vendored file, B-10's pin) */
        return { p: keys.p, k: keys.k };
    }
    catch(ex) {
        alert(ex);
        throw new Error(ex);
    }
}

/* task 13 / B-3: short out-of-band fingerprint of a pubkey — first 8 hex
   of H(pubKey), compared against the TOFU cache per name */
function fingerprint (pubKey) {
    return sha256.hex(pubKey).slice(0, 8);
}

/* task 14 / B-4 + C-1: counter-based pad — blocks of
   H(messageId ‖ counter ‖ secret), no chain. Structural: pad reuse
   requires repeating the counter sequence. Pure XOR over the framed
   bytes; the framing lives in encrypt/decrypt so the operation stays an
   involution (a prefix added inside cipher would be added twice on the
   decrypt side). */
function padXor (bytes, messageId, secret) {
    let padBytes = [],
        counter = 0;

    /* task 17 / A-1: append each new block instead of re-parsing the whole
       pad every iteration — the old loop was O(n²) (~119ms for a 16KiB
       message). Output is byte-identical: the pad IS the counter stream. */
    while(padBytes.length < bytes.length) {
        padBytes = padBytes.concat(hexToByteArr(sha256.hex(messageId + counter + secret)));
        counter++;
    }

    let out = [];
    for(let x = 0; x < bytes.length; x++) {
        out[x] = bytes[x] ^ padBytes[x];
    }
    return out;
}

/* task 14 / B-5 + K-2: HKDF-SHA256 over the raw Z — extract (empty salt)
   + expand (single 32-byte block), domain label in info */
function hkdfSha256 (ikm, info) {
    let prk = hexToByteArr(sha256.hmac("", ikm));
    return hexToByteArr(sha256.hmac(prk, info + String.fromCharCode(1)));
}

/* task 15 / B-6 + R-2 + og C3: PBKDF2-HMAC-SHA256 over the bundled
   js-sha256 — synchronous (the join flow must derive before the join
   emit; the server pushes history ahead of the ack) and secure-context
   independent (crypto.subtle is undefined on plain-HTTP production, N-6).
   50k iterations: ~0.1-0.3s once per room join. Cross-checked against
   node's pbkdf2Sync in the browser gate. */
const PBKDF2_ITERATIONS = 50000;

function pbkdf2Sha256 (pass, saltHex) {
    /* task 16 / V-6: fail fast on a malformed salt — the server only ever
       stores/returns /^[0-9a-f]{32}$/ (validated at room creation), so a
       throw here signals a server bug, not a bad password */
    if(typeof saltHex !== "string" || !/^[0-9a-f]{32}$/.test(saltHex)) {
        throw new Error("Invalid salt format");
    }
    let salt = hexToByteArr(saltHex),
        u = hexToByteArr(sha256.hmac(pass, salt.concat([0, 0, 0, 1]))),
        t = u.slice();

    for(let i = 1; i < PBKDF2_ITERATIONS; i++) {
        u = hexToByteArr(sha256.hmac(pass, u));
        for(let x = 0; x < 32; x++) t[x] ^= u[x];
    }
    return byteArrToHex(t);
}

/* task 31: ONE PBKDF2 master, TWO independent outputs — the wire verifier
   (what the server stores/compares, sent as `hash`) and the encryption key
   (never transmitted). Pre-task-31 the wire hash WAS the encryption key:
   anyone who captured or held one wire packet held the decryption key
   (blah.txt Critical, introduced by task 25). HKDF over the raw master
   bytes (hexToByteArr — hkdfSha256 takes byte arrays, like getSharedSecret's
   Z); distinct labels give independent outputs. Iterations stay at 50k:
   measured 298 ms at 50k in JS/V8, so 600k would block ~3.6 s per join
   (derivation must stay synchronous — see pbkdf2Sha256). The split, not
   the iteration count, is what removes the server's decryption access. */
function deriveRoomKeys (pass, saltHex) {
    let master = hexToByteArr(pbkdf2Sha256(pass, saltHex));
    return {
        encKey: byteArrToHex(hkdfSha256(master, "mechat-room-enc-v1")),
        verifier: byteArrToHex(hkdfSha256(master, "mechat-room-auth-v1"))
    };
}

/* task 15 / B-6: fresh salt for room creation */
function randomHexSalt () {
    let bytes = new Uint8Array(16),
        crypto = window.crypto || window.msCrypto;
    crypto.getRandomValues(bytes);
    return byteArrToHex(Array.prototype.slice.call(bytes));
}

/* task 25 / A-1 + task 31: open rooms (empty password) join with the FIXED
   salt, so the open/locked flag stays a constant comparison. The wire
   `hash` is the HKDF verifier (deriveRoomKeys().verifier), never the
   encryption key. OPENROOMHASH = deriveRoomKeys("", OPENROOMSALT).verifier;
   server.js hardcodes the same constant, provenance cross-checked in
   test/security.test.js. */
const OPENROOMSALT = "0".repeat(32);

function getSharedSecret (privKeyA, pubKeyB) {
    let Z = curve25519.sharedSecret([], privKeyA, pubKeyB).Z;
    return sha256.hex(hkdfSha256(Z, "mechat-dm-v2"));
}

/* task 14 / B-4 + C-2: the MAC binds conversation, class and id —
   ciphertext stops being portable across DM tabs and rooms */
function macContext (recipient, type, messageId) {
    return recipient + "|" + type + "|" + messageId + "|";
}

/* sprinkle B-7 / C-3: constant-time compare — XOR-accumulate over all
   bytes instead of toString() === exiting on the first difference */
function macEquals (a, b) {
    if(a.length !== b.length) return false;
    let diff = 0;
    for(let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
}

/* task 14 / B-4 + N-1: HMAC-SHA256 with the secret STRING as key —
   js-sha256 UTF-8-encodes it, so room passwords stop being hex-parsed
   into zero bytes.
   task 14 / B-8 + C-4: plaintext frame is a 2-byte length prefix, so the
   decrypt side slices by length instead of trim()-ing (whitespace and
   spaces-only survive exactly). 2 bytes cover 65535 > the 8160-byte
   ceiling the 16384-hex server cap implies. */
function encryptMessage (message, messageId, secret, recipient, type) {
    let messageBytes = strToUTF8Arr(message),
        framed = [(messageBytes.length >> 8) & 255, messageBytes.length & 255].concat(messageBytes),
        cipherBytes = padXor(framed, messageId, secret),
        ctHex = byteArrToHex(cipherBytes),
        mac = sha256.hmac(secret, macContext(recipient, type, messageId) + ctHex);
    return ctHex + mac;
}

function decryptMessage (message, messageId, secret, recipient, type) {
    let cipherBytes = hexToByteArr(message),
        macBytes = cipherBytes.splice(-32),
        mac = sha256.hmac(secret, macContext(recipient, type, messageId) + byteArrToHex(cipherBytes));

    if(macEquals(macBytes, hexToByteArr(mac))) {
        let framed = padXor(cipherBytes, messageId, secret),
            len = (framed[0] << 8) | framed[1];
        return byteArrToUTF8Str(framed.slice(2, 2 + len));
    }
    throw new Error("Message authentication failed.");
}

const getMessageId = (function () {
    let messageIV = generateMessageIV(),
        messageId = sha256.hex(messageIV);

    return  function () { 
                messageId = sha256.hex(messageId + messageIV);
                return messageId;
            };
})();

