function cryptoBytes (data) {
    if(typeof data === "string") return new TextEncoder().encode(data);
    if(data instanceof ArrayBuffer) return new Uint8Array(data);
    if(ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    if(Array.isArray(data)) return new Uint8Array(data);
    throw new Error("Invalid byte input");
}

async function sha256Hex (data) {
    let bytes = cryptoBytes(data),
        digest = await webCrypto().subtle.digest("SHA-256", bytes);
    return byteArrToHex(new Uint8Array(digest));
}

const HMAC_KEY_CACHE = new Map();

async function hmacKey (keyBytes) {
    let cacheKey = byteArrToHex(keyBytes),
        cached = HMAC_KEY_CACHE.get(cacheKey);
    if(cached) return cached;
    /* HMAC pads an empty key to its block size; a single zero byte is
       equivalent and works in runtimes that reject zero-length raw keys. */
    let importBytes = keyBytes.length ? keyBytes : new Uint8Array([0]),
        pending = webCrypto().subtle.importKey("raw", importBytes,
            { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
    if(HMAC_KEY_CACHE.size >= 512) HMAC_KEY_CACHE.clear();
    HMAC_KEY_CACHE.set(cacheKey, pending);
    try { return await pending; }
    catch(ex) {
        if(HMAC_KEY_CACHE.get(cacheKey) === pending) HMAC_KEY_CACHE.delete(cacheKey);
        throw ex;
    }
}

async function hmacSha256Hex (key, data) {
    let keyBytes = cryptoBytes(key),
        dataBytes = cryptoBytes(data),
        cryptoKey = await hmacKey(keyBytes),
        signature = await webCrypto().subtle.sign("HMAC", cryptoKey, dataBytes);
    return byteArrToHex(new Uint8Array(signature));
}

function generateMessageIV () {
    let IV = new Uint8Array(32),
        crypto = window.crypto || window.msCrypto;

    try {
        crypto.getRandomValues(IV);
        return IV;
    }
    catch(ex) {
        alert(ex);
        throw new Error(ex);
    }
}

const ECDH_CURVE = "P-384";
const ECDH_PUBLIC_BYTES = 97;
const DM_KDF_INFO = "mechat-dm-p384-v1";

function webCrypto () {
    let cryptoObj = window.crypto || window.msCrypto;
    if(!cryptoObj || !cryptoObj.subtle) throw new Error("WebCrypto requires HTTPS or localhost in a supported browser.");
    return cryptoObj;
}

async function generateKeys () {
    try {
        let pair = await webCrypto().subtle.generateKey(
            { name: "ECDH", namedCurve: ECDH_CURVE }, true, ["deriveBits"]),
            publicBytes = await webCrypto().subtle.exportKey("raw", pair.publicKey),
            privateJwk = await webCrypto().subtle.exportKey("jwk", pair.privateKey);
        return { p: Array.from(new Uint8Array(publicBytes)), k: privateJwk };
    }
    catch(ex) {
        alert(ex);
        throw new Error(ex);
    }
}

async function importPrivateKey (jwk) {
    if(!validPrivateJwk(jwk)) throw new Error("Invalid P-384 private key.");
    return webCrypto().subtle.importKey("jwk", jwk,
        { name: "ECDH", namedCurve: ECDH_CURVE }, false, ["deriveBits"]);
}

async function importPublicKey (pubKey) {
    if(!validPeerPubKey(pubKey)) throw new Error("Invalid public key.");
    return webCrypto().subtle.importKey("raw", new Uint8Array(pubKey),
        { name: "ECDH", namedCurve: ECDH_CURVE }, false, []);
}

async function validIdentityKeys (keys) {
    if(!keys || !validPeerPubKey(keys.p) || !validPrivateJwk(keys.k)) return false;
    try {
        await importPublicKey(keys.p);
        /* importPrivateKey validates d; its JWK already carries public x/y.
           Non-extractable CryptoKeys need not support exportKey, so compare
           with the raw point converted directly to Base64URL coordinates. */
        await importPrivateKey(keys.k);
        return keys.k.x === bytesToBase64Url(keys.p.slice(1, 49)) &&
               keys.k.y === bytesToBase64Url(keys.p.slice(49, 97));
    }
    catch(ex) { return false; }
}


async function fingerprint (pubKey) {
    /* Display 128 bits, but persist and compare the complete public key.
       A truncated display is convenient for humans, not the trust decision. */
    return (await sha256Hex(pubKey)).slice(0, 32);
}


function validSecret (secret) {
    return typeof secret === "string" && /^[0-9a-f]{64}$/.test(secret);
}


async function padXor (bytes, messageId, secret) {
    let padBytes = [],
        counter = 0;

    
    while(padBytes.length < bytes.length) {
        padBytes = padBytes.concat(hexToByteArr(await sha256Hex(messageId + counter + secret)));
        counter++;
    }

    let out = [];
    for(let x = 0; x < bytes.length; x++) {
        out[x] = bytes[x] ^ padBytes[x];
    }
    return out;
}


async function hkdfSha256 (ikm, info) {
    /* Preserve the prior HKDF: PRK = HMAC(zero-length key, IKM), followed by
       one T(1) block. WebCrypto supplies equivalent extract+expand semantics. */
    let key = await webCrypto().subtle.importKey("raw", cryptoBytes(ikm), "HKDF", false, ["deriveBits"]),
        bits = await webCrypto().subtle.deriveBits({
            name: "HKDF", hash: "SHA-256", salt: new Uint8Array(),
            info: new TextEncoder().encode(info)
        }, key, 256);
    return Array.from(new Uint8Array(bits));
}


const PBKDF2_ITERATIONS = 600000;

const OPENROOMSALT = "0".repeat(32);

/* Fixed keys for open rooms (empty password + fixed all-zero salt). PBKDF2
   still produces these, but the values are constants; skipping 600,000 JS
   iterations keeps mobile login/join instant. Verified against the PBKDF2
   derivation in the test suite. Open rooms are PUBLIC channels: their key
   is shipped in this file and must not be treated as confidential from the
   server. */
const OPENROOMENCKEY = "9acbd46cfea14706be5bf36edd6f13cd0b617a08f52e239b845ecebce1b1a95c",
    OPENROOMVERIFIER = "914f874944b9fbe3239962c9fb1ef2e86600ea6119c8279549f3bf37384543f7";

async function pbkdf2Sha256 (pass, saltHex, iterations) {
    if(typeof saltHex !== "string" || !/^[0-9a-f]{32}$/.test(saltHex)) {
        throw new Error("Invalid salt format");
    }
    iterations = iterations || PBKDF2_ITERATIONS;
    let salt = hexToByteArr(saltHex),
        u = hexToByteArr(await hmacSha256Hex(pass, salt.concat([0, 0, 0, 1]))),
        t = u.slice();

    for(let i = 1; i < iterations; i++) {
        u = hexToByteArr(await hmacSha256Hex(pass, u));
        for(let x = 0; x < 32; x++) t[x] ^= u[x];
    }
    return byteArrToHex(t);
}

/* Native PBKDF2 keeps the 600,000-iteration work factor off the main
   JavaScript loop. The async HMAC implementation remains for test/reference
   compatibility, not as a second cryptography dependency. */
async function pbkdf2Sha256Async (pass, saltHex, iterations) {
    if(typeof saltHex !== "string" || !/^[0-9a-f]{32}$/.test(saltHex)) {
        throw new Error("Invalid salt format");
    }
    iterations = iterations || PBKDF2_ITERATIONS;
    let key = await webCrypto().subtle.importKey(
            "raw", new TextEncoder().encode(pass), "PBKDF2", false, ["deriveBits"]),
        bits = await webCrypto().subtle.deriveBits(
            { name: "PBKDF2", salt: new Uint8Array(hexToByteArr(saltHex)), iterations: iterations, hash: "SHA-256" },
            key, 256);
    return byteArrToHex(new Uint8Array(bits));
}


async function deriveRoomKeys (pass, saltHex) {
    if(typeof saltHex !== "string" || !/^[0-9a-f]{32}$/.test(saltHex)) {
        throw new Error("Invalid salt format");
    }
    if(pass === "" && saltHex === OPENROOMSALT) {
        return { encKey: OPENROOMENCKEY, verifier: OPENROOMVERIFIER };
    }
    let master = hexToByteArr(await pbkdf2Sha256Async(pass, saltHex));
    return {
        encKey: byteArrToHex(await hkdfSha256(master, "mechat-room-enc-v1")),
        verifier: byteArrToHex(await hkdfSha256(master, "mechat-room-auth-v1"))
    };
}


function randomHexSalt () {
    let bytes = new Uint8Array(16),
        crypto = window.crypto || window.msCrypto;
    crypto.getRandomValues(bytes);
    return byteArrToHex(Array.prototype.slice.call(bytes));
}


function validPrivateJwk (jwk) {
    return jwk && typeof jwk === "object" && jwk.kty === "EC" && jwk.crv === ECDH_CURVE &&
        typeof jwk.x === "string" && typeof jwk.y === "string" && typeof jwk.d === "string";
}

function validPeerPubKey (pubKey) {
    return Array.isArray(pubKey) && pubKey.length === ECDH_PUBLIC_BYTES &&
        pubKey[0] === 4 && pubKey.every(b => Number.isInteger(b) && b >= 0 && b <= 255);
}

async function getSharedSecret (privKeyA, pubKeyB) {
    if(!validPeerPubKey(pubKeyB)) throw new Error("Invalid public key.");
    let privateKey = privKeyA && typeof privKeyA === "object" && privKeyA.type === "private" ? privKeyA : await importPrivateKey(privKeyA),
        publicKey = await importPublicKey(pubKeyB),
        bits = await webCrypto().subtle.deriveBits({ name: "ECDH", public: publicKey }, privateKey, 384),
        Z = Array.from(new Uint8Array(bits));
    if(Z.length !== 48 || Z.every(b => b === 0)) throw new Error("Invalid shared secret.");
    /* WebCrypto performs the P-384 point-on-curve and cofactor checks. */
    return sha256Hex(await hkdfSha256(Z, DM_KDF_INFO));
}


/* One secret is never used directly for two cryptographic purposes. Every
   context derives an independent subkey from the base secret with its own
   HKDF info label; message/file encryption and MAC keys are distinct. */
const SUBKEY_LABELS = {
    msgEnc: "mechat-msg-enc-v3",
    msgMac: "mechat-msg-mac-v3",
    fileMetaEnc: "mechat-file-meta-enc-v3",
    fileMetaMac: "mechat-file-meta-mac-v3",
    fileChunkEnc: "mechat-file-chunk-enc-v3",
    fileChunkMac: "mechat-file-chunk-mac-v3"
};

const SUBKEY_CACHE = new Map();

async function contextKeys (secret) {
    if(!validSecret(secret)) throw new Error("Invalid shared secret.");
    let cached = SUBKEY_CACHE.get(secret);
    if(cached) return cached;
    let pending = (async () => {
        let ikm = strToUTF8Arr(secret),
            keys = {};
        await Promise.all(Object.keys(SUBKEY_LABELS).map(async name => {
            keys[name] = byteArrToHex(await hkdfSha256(ikm, SUBKEY_LABELS[name]));
        }));
        return keys;
    })();
    if(SUBKEY_CACHE.size > 512) SUBKEY_CACHE.clear();
    SUBKEY_CACHE.set(secret, pending);
    try { return await pending; }
    catch(ex) {
        if(SUBKEY_CACHE.get(secret) === pending) SUBKEY_CACHE.delete(secret);
        throw ex;
    }
}


function macContext (recipient, type, messageId, sender, ts) {
    return "mechat-msg-v3|" + recipient + "|" + type + "|" + messageId + "|" +
           (sender || "") + "|" + (ts || "") + "|";
}


function macEquals (a, b) {
    if(a.length !== b.length) return false;
    let diff = 0;
    for(let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
}


async function encryptMessage (message, messageId, secret, recipient, type, ctx) {
    let keys = await contextKeys(secret),
        messageBytes = strToUTF8Arr(message),
        framed = [(messageBytes.length >> 8) & 255, messageBytes.length & 255].concat(messageBytes),
        cipherBytes = await padXor(framed, messageId, keys.msgEnc),
        ctHex = byteArrToHex(cipherBytes),
        mac = await hmacSha256Hex(keys.msgMac,
            macContext(recipient, type, messageId, ctx && ctx.sender, ctx && ctx.ts) + ctHex);
    return ctHex + mac;
}

async function decryptMessage (message, messageId, secret, recipient, type, ctx) {
    let keys = await contextKeys(secret),
        cipherBytes = hexToByteArr(message),
        macBytes = cipherBytes.splice(-32),
        mac = await hmacSha256Hex(keys.msgMac,
            macContext(recipient, type, messageId, ctx && ctx.sender, ctx && ctx.ts) + byteArrToHex(cipherBytes));

    if(macEquals(macBytes, hexToByteArr(mac))) {
        let framed = await padXor(cipherBytes, messageId, keys.msgEnc),
            len = (framed[0] << 8) | framed[1];
        return byteArrToUTF8Str(framed.slice(2, 2 + len));
    }
    throw new Error("Message authentication failed.");
}

const getMessageId = (function () {
    let messageIV = generateMessageIV(),
        pending = sha256Hex(messageIV);

    return function () {
        let current = pending.then(previous => sha256Hex(previous + byteArrToHex(messageIV)));
        pending = current; /* reserve this link before any concurrent await */
        return current;
    };
})();
