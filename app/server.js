"use strict";

const fs = require("fs"),
    nodeCrypto = require("crypto"),
    config = require("config"),
    compress = require("compression"),
    favicon = require("serve-favicon"),
    express = require("express"),
    http = require("http"),
    socketio = require("socket.io"),
    app = express();

/* task 18 / C-4: the hex/timestamp helpers live in js/util.js — the same
   file the browser bundle concatenates (guarded module.exports there) */
const { byteArrToHex, hexToByteArr, getFormattedUTCTimestamp } = require("./js/util.js");

const HOST = "server",
    PORT = config.get("port"),
    /* task 18 / B-3: __dirname-relative like every other read below — the
       old CWD-relative read died when the server was started from app/ */
    VERSION = JSON.parse(fs.readFileSync(__dirname + "/../package.json")).version,
    START_TS = Date.now();

/* task 25 / A-1 + A-4: the room "hash" on the wire is now PBKDF2(pass, salt)
   — the client's roomKey — not sha256(pass), so a sniffed join hash no longer
   cracks instantly (50k iterations per guess). Open rooms join with the FIXED
   salt "0"x32, keeping the open/locked flag a constant comparison:
   OPENROOMHASH = PBKDF2-HMAC-SHA256("", hex"0000...0", 50000) = 32 bytes.
   Hardcoded (no boot-time KDF): provenance = node crypto pbkdf2Sync,
   cross-checked in test/security.test.js against both this constant and the
   client's js-sha256 derivation. Server stays hash-OPAQUE (string compare). */
const OPENROOMSALT = "0".repeat(32),
    OPENROOMHASH = "828308a2cfbb4b2d7c0f40896b2df68c99324aad2df104eab5ad2570cf898426";

/* task 25 / A-4: messageid present ⇒ 64 lowercase hex (what getMessageId
   always emits); absent stays tolerated (B-6 direct-emit precedent) */
const MESSAGEID_RE = /^[0-9a-f]{64}$/;

const server = http.createServer(app);

/* task 25 / A-8o: origin check on the handshake — any website can otherwise
   open a socket (CSWSH). No Origin header ⇒ allow (node clients, tools).
   Behind a proxy, Host must still equal the public origin's host. */
const io = socketio(server, {
    allowRequest: (req, callback) => {
        let origin = req.headers.origin;
        if(!origin) return callback(null, true);
        try { return callback(null, new URL(origin).host === req.headers.host); }
        catch(ex) { return callback(null, false); }
    }
});

const messages = {};
const roomHashes = {};
const roomSalts = {}; /* task 15 / B-6: PBKDF2 salt per room, set at creation */
/* task 18 / B-4: O(1) name→socket index (was an O(n) scan per receipt/DM/
   name-check). Maintained in setSocketName and the disconnect handler. */
const socketsByName = new Map();

function createMessage (message) {
    return { 
        type: message.type || 0,
        sender: message.sender || HOST,
        recipient: message.recipient || HOST,
        ts: message.ts || getFormattedUTCTimestamp(),
        message: message.message || ""
    };
}

function broadcastMessage (message) {
    let msg = createMessage(message);
    messages[HOST].push(msg);
    if(messages[HOST].length > MAX_SERVER_HISTORY) messages[HOST].splice(0, messages[HOST].length - MAX_SERVER_HISTORY);
    io.emit("message", msg);
}

function serverMessageToRoom (room, message) {
    io.to(room).emit("message", createMessage({ type: 0, sender: room, recipient: room, message: message }));
}

function getUsers () {
    return [...io.sockets.sockets.values()].map(s => {
        return { name: s.name, pubKey: s.pubKey };
    })
    .filter(p => p.name && p.pubKey && p.pubKey.length);
}

/* --- task 8: rate limiting (strict + simple: fixed per-socket token buckets,
   constants here by decision — no config, no deps) --- */

const RATELIMITS = {
    message: { capacity: 10, refillPerSec: 5 },
    room: { capacity: 10, refillPerSec: 1 / 6 },
    name: { capacity: 5, refillPerSec: 1 / 6 },
    pubkey: { capacity: 5, refillPerSec: 1 / 6 }, /* task 11 / B-20 */
    roominfo: { capacity: 10, refillPerSec: 1 / 6 }, /* task 16 / V-12 */
    /* task 21: file transfer — the server is a dumb relay for the E2E
       envelopes; these buckets keep a raw client from flooding chunk relays */
    filebegin: { capacity: 10, refillPerSec: 1 / 6 },
    filechunk: { capacity: 64, refillPerSec: 100 }, /* ~6.4MB/s at 64KiB chunks */
    fileack: { capacity: 128, refillPerSec: 150 },
    filecancel: { capacity: 10, refillPerSec: 1 / 6 } /* task 22 */
};

const MAX_SERVER_HISTORY = Number(process.env.MECHAT_MAX_HISTORY) || 500;
/* task 15 / B-22: room history cap, server-tab parity (decision owner) */
const MAX_ROOM_HISTORY = Number(process.env.MECHAT_MAX_ROOM_HISTORY) || 500;
/* task 16 / V-3: hard cap on rooms per socket (join-storm exhaustion).
   Env-overridable like the history caps — the 10-burst join rate limit
   makes 100+ real joins undrivable in a test. */
const MAX_ROOMS_PER_SOCKET = Number(process.env.MECHAT_MAX_ROOMS) || 100;
/* sprinkle B-15 / N-4: hex-length cap = 2*(16384 plaintext bytes + 2
   length-prefix bytes) + 64 hex MAC. Covers the client's 16384-byte cap
   exactly; the old 16384 (= 8192 bytes) silently rejected multibyte
   messages past ~4K chars. */
const MAX_MESSAGE_HEX = 32836;

/* task 21: file transfer bounds. 50MB = 800 chunks of 64KiB. The hex caps
   are derived, not magic: chunk = 2*65536 + 64 hex MAC; meta blob =
   2*(2-byte frame + 4*128 max UTF-8 bytes per char) + 64 hex MAC. */
const MAX_FILE_BYTES = 50 * 1024 * 1024;
const FILE_CHUNK_HEX = 65536;
const MAX_FILE_CHUNK_HEX = 2 * FILE_CHUNK_HEX + 64;
const MAX_FILE_META_HEX = 2 * (2 + 4 * 128) + 64;
const MAX_FILE_SENDS_PER_SOCKET = 8;
const FILE_ID_RE = /^[0-9a-f]{64}$/;

/* task 25 / A-1: /messages/:room is the one unthrottled read — with the
   bare-H(pass) gate it was a silent password oracle (~7.4k guesses/s probed;
   evidence/security-audit-2.md). Per-IP token bucket, same strict-and-simple
   shape as the socket buckets: 20 burst, 1 per 2s (a real client reads a
   room's history once per join/click), 429 on empty. Idle buckets are pruned
   when the map outgrows 1024 entries. */
const HISTORY_RL = { capacity: 20, refillPerSec: 0.5 };
const historyBuckets = new Map();

function historyAllowed (ip) {
    let now = Date.now();
    if(historyBuckets.size > 1024) {
        for(let [key, b] of historyBuckets) {
            if(now - b.ts > 300000) historyBuckets.delete(key);
        }
    }
    let bucket = historyBuckets.get(ip) || { tokens: HISTORY_RL.capacity, ts: now };
    bucket.tokens = Math.min(HISTORY_RL.capacity, bucket.tokens + (now - bucket.ts) / 1000 * HISTORY_RL.refillPerSec);
    bucket.ts = now;
    historyBuckets.set(ip, bucket);
    if(bucket.tokens < 1) return false;
    bucket.tokens -= 1;
    return true;
}

function rateAllowed (socket, kind) {
    let bucket = socket.limits[kind],
        rule = RATELIMITS[kind],
        now = Date.now();

    bucket.tokens = Math.min(rule.capacity, bucket.tokens + (now - bucket.ts) / 1000 * rule.refillPerSec);
    bucket.ts = now;

    if(bucket.tokens < 1) return false;
    bucket.tokens -= 1;
    return true;
}

/* trailing-edge coalescer: join storms stop being O(users x rooms) per event */
let roomsTimer = null;

function broadcastRooms () {
    if(roomsTimer) return;
    roomsTimer = setTimeout(() => {
        roomsTimer = null;
        io.emit("rooms", getRooms());
    }, 100);
}

/* task 11 / B-20: same trailing-edge coalescer for the users broadcast
   (set pubkey is the only high-frequency trigger) */
let usersTimer = null;

function broadcastUsers () {
    if(usersTimer) return;
    usersTimer = setTimeout(() => {
        usersTimer = null;
        io.emit("users", getUsers());
    }, 100);
}

function getUsersInRoom (room) {
    let p = io.sockets.adapter.rooms.get(room);

    /* task 18 / B-5: always an array (was 0-or-array — callers were saved by
       truthiness checks alone) */
    if(!p) return [];
    return [...p].map(socketId => io.sockets.sockets.get(socketId).name);
}

/* task 18 / B-5: pure getter — the roomHashes/roomSalts sweep that used to
   ride along as a broadcast side effect is explicit in the leave and
   disconnect handlers */
function getRooms () {
    let rooms = Object.keys(roomHashes).filter(room => io.sockets.adapter.rooms.has(room)).map(room => {
        let users = getUsersInRoom(room);
        if(users.length) return { room: room, hash: roomHashes[room] === OPENROOMHASH ? false : true, users: users };
    }).filter(Boolean).sort((a, b) => a.room < b.room ? -1 : a.room > b.room ? 1 : 0);

    return rooms;
}

function getRoom (room) {
    if(room.substring(0, 1) !== "#") return 0;
    if(io.sockets.adapter.rooms.has(room)) return room;
    return 0;
}

function getSocketByName (name) {
    /* task 18 / B-4: O(1) map lookup (was a full socket scan per call) */
    return socketsByName.get(name) || null;
}

function socketReady (socket) {
    if(socket.name && socket.name.length) return true;
    socket.emit("message", createMessage({ type: 4, message: "*** you need to choose a name first ***" }));
    return false;
}

function setSocketName (socket, name, next) {
    let oldname = socket.name;

    let result = { 
        success: false,
        message: createMessage({ message: "unknown error" })
    }

    if(typeof name !== "string" || !name.length || name === HOST) {
        result.message = createMessage({ type: 4, message: "invalid or missing name" });
        next(result);
        return;
    }
    if(name.length > 20) {
        result.message = createMessage({ type: 4, message: "name can not be longer than 20 characters" });
        next(result);
        return;
    }
    if(getSocketByName(name)) {
        result.message = createMessage({ type: 4, message: "name unavailable" });
        next(result);
        return;
    }
    if(!validNameFormat(name)) {
        result.message = createMessage({ type: 4, message: "name can only contain alphanumeric/hyphen/underscore characters" });
        next(result);
        return;
    }

    /* task 18 / B-4: keep the name index in step with the rename */
    if(oldname && socketsByName.get(oldname) === socket) socketsByName.delete(oldname);
    socketsByName.set(name, socket);
    socket.name = name;
    result.success = true;
    result.message = createMessage({ message: "name set to [" + socket.name + "]" });
    next(result);

    console.log(result.message.message + " for socket: " + socket.id);

    if(socket.init) {
        socket.init = false;
        broadcastMessage({ message: "[" + socket.name + "] connected" });
        return;
    }
    
    broadcastMessage({ message: "[" + oldname + "] renamed to [" + socket.name + "]" });
}

/* task 11 / B-0b: a pubkey must be 32 integers in 0-255, not all zero.
   Kills the 32-char string, the NaN/null-filled array (byteArrToHex used to
   die on it), and degenerate all-zero keys. Full low-order-point rejection
   needs curve math server-side — deferred to the wave-4 wire-format work. */
function validPubKey (pubKey) {
    return Array.isArray(pubKey) && pubKey.length === 32 &&
        pubKey.every(b => Number.isInteger(b) && b >= 0 && b <= 255) &&
        pubKey.some(b => b !== 0);
}

function setSocketPubKey (socket, pubKey, next) {
    let result = { 
        success: false,
        message: createMessage({ message: "invalid pubkey" })
    }

    if(validPubKey(pubKey)) {
        socket.pubKey = pubKey;
        result.success = true;
        result.message = createMessage({ message: "public key set to [" + byteArrToHex(pubKey) + "]" });
    }

    broadcastUsers();
    broadcastRooms();

    next(result);
}

function validNameFormat (string) {
    return string.match(/^[a-z0-9-_]+$/i);
}

/* task 25 / A-5: security headers + no framework banner. The app ships zero
   inline script/style, so the CSP is strict; Google Fonts stays allowed for
   stylesheets/fonts until self-hosting (deferred, audit A-8). */
app.disable("x-powered-by");
app.use((req, res, next) => {
    res.set("Content-Security-Policy",
        "default-src 'self'; " +
        "script-src 'self'; " +
        "style-src 'self' https://fonts.googleapis.com; " +
        "font-src 'self' https://fonts.gstatic.com; " +
        "connect-src 'self' ws: wss:; " +
        "img-src 'self' data: blob:; " +
        "frame-ancestors 'none'; " +
        "base-uri 'self'; " +
        "object-src 'none'");
    res.set("X-Content-Type-Options", "nosniff");
    res.set("X-Frame-Options", "DENY");
    res.set("Referrer-Policy", "same-origin");
    next();
});

/* task 12 / B-2: room-name charset — same spirit as validNameFormat.
   Breaking for odd-named rooms by decision (2026-12-17): names outside
   this set stop being joinable. */
function validRoomFormat (room) {
    return room.match(/^#[a-z0-9-_.#+]{1,20}$/i);
}

app.set("json spaces", 2);
app.use(compress());

/* third party libraries*/
app.locals.thirdparty = fs.readFileSync(__dirname + "/js/curve25519.js") + 
                        fs.readFileSync(__dirname + "/js/js-sha256.js");
/* cache client side js */
app.locals.main       = fs.readFileSync(__dirname + "/js/client.js") +
                        fs.readFileSync(__dirname + "/js/util.js") +
                        fs.readFileSync(__dirname + "/js/crypto.js") +
                        fs.readFileSync(__dirname + "/js/ui.js") +
                        /* task 21: file transfer layer (E2E, relayed) —
                           before fx.js: fx stays last (DG-6) */
                        fs.readFileSync(__dirname + "/js/files.js") +
                        /* task 19: cyberpunk interface layer (pure fx —
                           appends to the bundle, no server logic) */
                        fs.readFileSync(__dirname + "/js/fx.js");

app.use(favicon(__dirname + "/favicon.ico"));
app.use("/css", express.static(__dirname + "/css"));

app.get("/", (req, res) => {
    res.sendFile(__dirname + "/index.html");
});

app.get("/js/:file.js", (req, res, next) => {
    if(app.locals[req.params.file]) {
        res.type("application/javascript");
        res.send(app.locals[req.params.file]);
        return;
    }
    next();
});

app.get("/messages", (req, res) => {
    res.json({ messages: messages[HOST] });
});

/* task 15 / B-17: room history read requires the room hash (now the PBKDF2
   room key — A-1). /messages (server tab) stays open by design — documented.
   task 18 / B-7: next() belongs to the no-match 404 fallthrough only.
   task 25 / A-1: per-IP throttle in front of the hash comparison. */
app.get("/messages/:room", (req, res, next) => {
    let room = "#" + req.params.room;
    if(!getRoom(room)) return next(); /* no room -> 404 fallthrough */
    if(!historyAllowed(req.ip)) {
        res.status(429).json({ error: "too many history reads, slow down" });
        return;
    }
    if(roomHashes[room] === req.query.hash) {
        res.json({ messages: messages[room] });
    }
    else next();
});

/* task 11 / B-19: test-only state endpoint for proving the disconnect prune
   (env-gated like MECHAT_MAX_HISTORY — off by default) */
if(process.env.MECHAT_DEBUG_ROOMS) {
    app.get("/_debug/state", (req, res) => {
        res.json({ rooms: Object.keys(messages), roomHashes: Object.keys(roomHashes) });
    });
}

io.on("connection", socket => {
    console.log("new socket connected: " + socket.id);

    socket.name = "";
    socket.pubKey = [];
    socket.init = true;
    socket.joinedRooms = new Set(); /* task 11 / B-19: socket.io 4 empties
        socket.rooms before disconnect fires — track joins here instead */
    socket.fileSends = new Map(); /* task 21: id → { size, seq } for in-flight file sends */
    socket.limits = {};
    for(let kind of Object.keys(RATELIMITS)) socket.limits[kind] = { tokens: RATELIMITS[kind].capacity, ts: Date.now() };
    
    socket.emit("init", { version: VERSION, instance: START_TS });
    socket.emit("message", createMessage({ type: 7, message: "please enter a name to enable chat" }));
    
    /* task 11 / B-18: every ack-style event tolerates an ack-less emit —
       a raw client sending one kills the process otherwise */
    socket.on("set name", (name, next) => {
        next = typeof next === "function" ? next : () => {};
        if(!rateAllowed(socket, "name")) {
            next({ success: false, message: createMessage({ type: 4, message: "*** too many name changes, slow down ***" }) });
            return;
        }
        setSocketName(socket, name, next);
    });

    socket.on("set pubkey", (pubKey, next) => {
        next = typeof next === "function" ? next : () => {};
        if(!rateAllowed(socket, "pubkey")) {
            next({ success: false, message: createMessage({ type: 4, message: "*** too many pubkey updates, slow down ***" }) });
            return;
        }
        setSocketPubKey(socket, pubKey, next);
    });

    /* task 15 / B-6: room salt lookup for the /join KDF flow. O(1) read, no
       broadcast — but rate-limited (task 16 / V-12: 10 burst, 1/6s) so a raw
       client can't rapid-probe room names for existence. Silent fail shape:
       { salt: null }, indistinguishable from "no salt". Ack-wrapped per B-18. */
    socket.on("room info", (room, next) => {
        next = typeof next === "function" ? next : () => {};
        if(!rateAllowed(socket, "roominfo")) {
            next({ salt: null });
            return;
        }
        if(typeof room !== "string") {
            next({ salt: null });
            return;
        }
        if(room.substring(0, 1) !== "#") room = "#" + room;
        next({ salt: getRoom(room) && roomSalts[room] ? roomSalts[room] : null });
    });
    
    socket.on("join room", (room, hash, salt, next) => {
        next = typeof next === "function" ? next : () => {};
        /* direct emitters without a salt (tests, tools): the callback sits
           in the salt slot — shift it. Saltless creation generates one. */
        if(typeof salt === "function") {
            next = salt;
            salt = null;
        }
        if(!socketReady(socket)) return;
        if(!rateAllowed(socket, "room")) {
            next({ success: false, message: createMessage({ type: 4, message: "*** too many room changes, slow down ***" }) });
            return;
        }
        if(typeof room !== "string") {
            next({ success: false, message: createMessage({ type: 4, message: "*** invalid room name ***" }) });
            return;
        }
        if(typeof hash !== "string") {
            next({ success: false, message: createMessage({ type: 4, message: "*** invalid room hash ***" }) });
            return;
        }
        if(room.substring(0, 1) !== "#") room = "#" + room;
        if(room.length > 21) {
            next({ success: false, message: createMessage({ type: 4, message: "*** room name can not be longer than 20 characters ***" }) });
            return;
        }
        if(!validRoomFormat(room)) {
            next({ success: false, message: createMessage({ type: 4, message: "*** room name can only contain letters, digits, hyphen, underscore, dot, plus and hash characters ***" }) });
            return;
        }
        /* task 16 / V-3: hard cap — before the create-branch, so a rejected
           join doesn't orphan an empty room */
        if(socket.joinedRooms.size >= MAX_ROOMS_PER_SOCKET) {
            next({ success: false, message: createMessage({ type: 4, message: "*** too many rooms joined ***" }) });
            return;
        }
        if(getRoom(room)) {
            if(roomHashes[room] !== hash) {
                next({ success: false, message: createMessage({ type: 4, message: "*** invalid password for [" + room + "] ***" }) });
                return;
            }
            if(getUsersInRoom(room).includes(socket.name)) {
                next({ success: false, message: createMessage({ type: 4, message: "*** [" + socket.name + "] is already in [" + room + "] ***" }) });
                return;
            }
        } 
        else {
            messages[room] = [];
            roomHashes[room] = hash;
            /* task 15 / B-6: creation stores the client's salt when well-
               formed, else the server generates one (direct-emit clients
               and the creator race stay sane) */
            roomSalts[room] = (typeof salt === "string" && /^[0-9a-f]{32}$/.test(salt))
                ? salt
                : nodeCrypto.randomBytes(16).toString("hex");
        }
        socket.join(room);
        socket.joinedRooms.add(room);
        socket.emit("messages", messages[room]);
        broadcastRooms();
        next({ success: true, salt: roomSalts[room], message: createMessage({ message: "joined room [" + room + "]" }) });
        let users = getUsersInRoom(room);
        serverMessageToRoom(room, "[" + socket.name + "] has joined [" + room +"]");
        serverMessageToRoom(room, users.length + " user(s) in room: [" + users.join(", ") + "]");    
    });
    
    socket.on("leave room", (room, next) => {
        next = typeof next === "function" ? next : () => {};
        if(!socketReady(socket)) return;
        if(!rateAllowed(socket, "room")) {
            next({ success: false, message: createMessage({ type: 4, message: "*** too many room changes, slow down ***" }) });
            return;
        }
        if(typeof room !== "string") {
            next({ success: false, message: createMessage({ type: 4, message: "*** invalid room name ***" }) });
            return;
        }
        if(room.substring(0, 1) !== "#") room = "#" + room;
        if(socket.rooms.has(room)) {
            socket.leave(room);
            socket.joinedRooms.delete(room);
            broadcastRooms();
            next({ success: true, message: createMessage({ message: "left room [" + room + "]" }) });
            if(getRoom(room)) {
                let users = getUsersInRoom(room);
                serverMessageToRoom(room, "[" + socket.name + "] has left [" + room +"]");
                serverMessageToRoom(room, users.length + " user(s) in room: [" + users.join(", ") + "]");
            }
            else {
                /* task 18 / B-5: explicit sweep — history, hash and salt all
                   go with the emptied room (hash/salt used to survive until
                   some broadcast's getRooms() swept them) */
                delete messages[room];
                delete roomHashes[room];
                delete roomSalts[room];
            }
            return;
        }
        next({ success: false, message: createMessage({ type: 4, message: "*** user is not in room [" + room + "] ***" }) });
    });

    socket.on("message", message => {
        if(!socketReady(socket)) return;
        /* task 11 / B-18: boundary type guards — a malformed packet is
           dropped, not fatal (no recipient, null, no-arg, scalar all reach
           this handler from a raw client) */
        if(!message || typeof message !== "object") return;
        if(typeof message.message !== "string" || !message.message) return;
        /* task 18 / B-6: type boundary guard — a raw client must not inject
           arbitrary render classes (4-7 ride every pane). Absent stays
           tolerated (direct-emit clients); the per-branch check narrows to
           the legal classes below. task 25 / A-4: messageid is 64-hex when
           present (what the client always emits). */
        if(message.type !== undefined && (!Number.isInteger(message.type) || message.type < 1 || message.type > 3)) return;
        if(message.messageid !== undefined && (typeof message.messageid !== "string" || !MESSAGEID_RE.test(message.messageid))) return;
        if(!rateAllowed(socket, "message")) {
            socket.emit("message", createMessage({ type: 4, message: "*** sending too fast, messages dropped ***" }));
            return;
        }
        if(message.message.length > MAX_MESSAGE_HEX) {
            socket.emit("message", createMessage({ type: 4, message: "*** exceeded max message length of " + MAX_MESSAGE_HEX + " ***" }));
            return;
        }

        if(typeof message.recipient !== "string") return;

        /* task 25 / A-2: field allowlist — the stored/emitted packet is
           BUILT from known fields, not the relayed object. A raw client's
           extra properties (probe: a 200KB `evil` field rode through into
           room history and replayed to every joiner) die here; `hash` is
           checked in the room branch and never copied. */
        let packet = {
            type: message.type,
            message: message.message,
            recipient: message.recipient,
            sender: socket.name,
            ts: getFormattedUTCTimestamp()
        };
        if(message.messageid !== undefined) packet.messageid = message.messageid;

        if(message.recipient.substring(0, 1) === "#") {
            let room = getRoom(message.recipient);

            /* task 16 / V-1: hash must be a string. The strict === below
               already drops non-strings — this makes the intent explicit.
               Room branch only: DMs legitimately carry no hash. */
            if(typeof message.hash !== "string") return;

            /* task 15 / B-21: membership — the hash alone admits anyone
               who ever learned the password (probe P5) */
            if(room && message.hash === roomHashes[room] && socket.rooms.has(message.recipient)) {
                /* task 18 / B-6: cross-branch — a room carries room text (2)
                   or /me (3), never a DM-typed packet */
                if(packet.type === 2 || packet.type === 3) {
                    messages[room].push(packet);
                    if(messages[room].length > MAX_ROOM_HISTORY) messages[room].splice(0, messages[room].length - MAX_ROOM_HISTORY);
                    socket.nsp.to(room).emit("message", packet);
                }
            }
        }
        else {
            let recipient = getSocketByName(message.recipient);
            /* task 18 / B-6: cross-branch — a DM carries DM text (1) or /me
               (3), never a room-typed packet */
            if(recipient && (packet.type === 1 || packet.type === 3)) {
                /* sprinkle B-24: a self-DM is one socket — emitting to both
                   delivered it (and its receipt) twice */
                if(recipient === socket) socket.emit("message", packet);
                else {
                    socket.emit("message", packet);
                    recipient.emit("message", packet);
                }
            }
        }
    });

    socket.on("receipt", receipt => {
        if(!socketReady(socket)) return;
        if(!receipt || typeof receipt !== "object") return;
        /* task 25 / A-2: normalized like messages — 64-hex messageid, string
           recipient; routing still uses the SENT sender (the original DM
           sender — the relay target), while the delivered packet carries the
           server-stamped emitter as sender */
        if(typeof receipt.messageid !== "string" || !MESSAGEID_RE.test(receipt.messageid)) return;
        if(typeof receipt.recipient !== "string" || !receipt.recipient.length) return;
        let s = getSocketByName(receipt.sender);
        /* task 11 / B-0a: unknown sender must not take the process down */
        if(s) s.emit("receipt", { messageid: receipt.messageid, sender: socket.name, recipient: receipt.recipient });
    });

    /* --- task 21: file transfer relay --------------------------------
       Dumb relay + guards; the envelopes are E2E (the server never sees
       filenames or plaintext). Strict in-order seq per transfer keeps
       the per-socket state O(1) and the receiver's seq map tight. */

    socket.on("file:begin", meta => {
        if(!socketReady(socket)) return;
        if(!meta || typeof meta !== "object") return;
        let { to, id, size, blob } = meta;

        if(typeof to !== "string" || !to.length) return;
        if(typeof id !== "string" || !FILE_ID_RE.test(id)) return;
        if(!Number.isInteger(size) || size < 0 || size > MAX_FILE_BYTES) return;
        if(typeof blob !== "string" || blob.length % 2 !== 0 || blob.length > MAX_FILE_META_HEX || !/^[0-9a-f]*$/.test(blob)) return;

        if(socket.fileSends.size >= MAX_FILE_SENDS_PER_SOCKET) {
            socket.emit("message", createMessage({ type: 4, message: "*** too many concurrent file sends (" + MAX_FILE_SENDS_PER_SOCKET + ") ***" }));
            return;
        }
        if(!rateAllowed(socket, "filebegin")) {
            socket.emit("message", createMessage({ type: 4, message: "*** starting too many file transfers, slow down ***" }));
            return;
        }

        let recipient = getSocketByName(to);
        if(!recipient) return;

        /* task 25 / A-3s: a zero-byte file has no chunks — the send-state
           entry would otherwise live until disconnect (only the chunk
           handler deletes). Relay the begin; store nothing. */
        if(size > 0) socket.fileSends.set(id, { size: size, seq: 0 });
        recipient.emit("file:begin", { from: socket.name, id: id, size: size, blob: blob });
    });

    socket.on("file:chunk", chunk => {
        if(!socketReady(socket)) return;
        if(!chunk || typeof chunk !== "object") return;
        let { to, id, seq, ct } = chunk;

        if(typeof to !== "string" || !to.length) return;
        if(typeof id !== "string" || !FILE_ID_RE.test(id)) return;
        if(!Number.isInteger(seq) || seq < 0) return;
        if(typeof ct !== "string" || ct.length % 2 !== 0 || ct.length > MAX_FILE_CHUNK_HEX) return;

        if(!rateAllowed(socket, "filechunk")) return; /* silent drop — the sender's stall timer aborts */

        let state = socket.fileSends.get(id);
        if(!state) return; /* no begin from this socket (or already complete) */
        if(seq !== state.seq) return; /* strict in-order — one TCP stream */
        if(seq * FILE_CHUNK_HEX >= state.size) return; /* past the declared size */

        let recipient = getSocketByName(to);
        if(!recipient) return;

        state.seq++;
        recipient.emit("file:chunk", { from: socket.name, id: id, seq: seq, ct: ct });

        if(state.seq >= Math.ceil(state.size / FILE_CHUNK_HEX)) socket.fileSends.delete(id);
    });

    socket.on("file:ack", ack => {
        if(!socketReady(socket)) return;
        if(!ack || typeof ack !== "object") return;
        let { to, id, seq } = ack;

        if(typeof to !== "string" || !to.length) return;
        if(typeof id !== "string" || !FILE_ID_RE.test(id)) return;
        if(!Number.isInteger(seq) || seq < 0) return;
        if(!rateAllowed(socket, "fileack")) return;

        let s = getSocketByName(to);
        if(s) s.emit("file:ack", { from: socket.name, id: id, seq: seq });
    });

    socket.on("file:cancel", cancel => {
        if(!socketReady(socket)) return;
        if(!cancel || typeof cancel !== "object") return;
        let { to, id } = cancel;

        if(typeof to !== "string" || !to.length) return;
        if(typeof id !== "string" || !FILE_ID_RE.test(id)) return;
        if(!rateAllowed(socket, "filecancel")) return;

        /* free this socket's send slot if it owns the transfer — a cancel
           releases the 8-concurrent cap immediately */
        socket.fileSends.delete(id);

        let s = getSocketByName(to);
        if(s) s.emit("file:cancel", { from: socket.name, id: id });
    });

    socket.on("disconnect", () => {
        console.log("disconnect: " + socket.id);
        if(socket.name) {
            broadcastMessage({ message: "[" + socket.name + "] disconnected" });
            /* task 18 / B-4: drop the name route before the name goes */
            if(socketsByName.get(socket.name) === socket) socketsByName.delete(socket.name);
            delete socket.name;
            delete socket.pubKey;
        }
        /* task 11 / B-19: prune room history emptied by disconnects.
           socket.rooms is already empty here (socket.io 4 deletes from the
           adapter first) — iterate the join-time set instead.
           task 18 / B-5: roomHashes/roomSalts are pruned here too — the
           getRooms() broadcast sweep is gone. */
        for(let room of socket.joinedRooms) {
            if(!io.sockets.adapter.rooms.has(room)) {
                delete messages[room];
                delete roomHashes[room];
                delete roomSalts[room];
            }
        }
        socket.joinedRooms.clear();
        socket.fileSends.clear(); /* task 21: in-flight send state dies with the socket */
        broadcastUsers();
        broadcastRooms();
    });

    socket.on("error", error => {
        console.log("socket error: " + error);
    });
});

/* task 11 / B-18: last line of defense — every known crasher has a direct
   guard, but one bad packet should not kill the server (decision owner:
   include). Logs and continues. */
process.on("uncaughtException", err => {
    console.error("uncaught exception (server continuing):", err);
});

server.listen(PORT, () => {
    // init here
    messages[HOST] = [];
    console.log("Express server started on port " + server.address().port);
});