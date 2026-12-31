"use strict";

const fs = require("fs"),
    nodeCrypto = require("crypto"),
    config = require("config"),
    compress = require("compression"),
    express = require("express"),
    http = require("http"),
    socketio = require("socket.io"),
    app = express();


const { byteArrToHex, hexToByteArr, getFormattedUTCTimestamp } = require("./js/util.js");

const HOST = "server",
    PORT = config.get("port"),
    
    VERSION = JSON.parse(fs.readFileSync(__dirname + "/../package.json")).version,
    START_TS = Date.now();


const OPENROOMSALT = "0".repeat(32),
    OPENROOMHASH = "914f874944b9fbe3239962c9fb1ef2e86600ea6119c8279549f3bf37384543f7",
    DEFAULT_ROOM = "#general";


function envLimit (name, fallback, min, max) {
    let raw = process.env[name];
    if(raw === undefined) return fallback;
    let value = Number(raw);
    return Number.isSafeInteger(value) && value >= min && value <= max ? value : fallback;
}

const TRUST_PROXY = process.env.MECHAT_TRUST_PROXY === "1" || config.get("env") === "prod";
if(TRUST_PROXY) app.set("trust proxy", 1);


const MESSAGEID_RE = /^[0-9a-f]{64}$/;
const TIMESTAMP_RE = /^\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2} UTC$/;

const server = http.createServer(app);


const io = socketio(server, {
    /* mobile tab throttling/backgrounding can delay pong replies; tolerate
       a longer stall before dropping a transfer-capable connection */
    pingInterval: 20000,
    pingTimeout: 60000,
    maxHttpBufferSize: 2 * 1024 * 1024,
    allowRequest: (req, callback) => {
        let origin = req.headers.origin;
        if(origin) {
            try {
                if(new URL(origin).host !== req.headers.host) return callback("origin mismatch", false);
            }
            catch(ex) { return callback("invalid origin", false); }
        }
        /* Only the initial handshake allocates a slot; polling requests and
           polling→WebSocket upgrades carry an existing Engine.IO sid. */
        if(req._query && req._query.sid) return callback(null, true);
        let ip = socketClientIp({ handshake: { headers: req.headers, address: req.socket.remoteAddress } });
        if(io.engine.clientsCount >= MAX_SOCKETS) return callback("server connection limit", false);
        if((socketsByIp.get(ip) || 0) >= MAX_SOCKETS_PER_IP) return callback("IP connection limit", false);
        return callback(null, true);
    }
});
io.engine.on("connection_error", err => {
    console.log("socket connection error:", err && err.message ? err.message : "unknown");
});
io.engine.on("connection", conn => {
    let ip = socketClientIp({ handshake: { headers: conn.request.headers, address: conn.request.socket.remoteAddress } });
    socketsByIp.set(ip, (socketsByIp.get(ip) || 0) + 1);
    conn.once("close", () => {
        let count = socketsByIp.get(ip) || 0;
        if(count <= 1) socketsByIp.delete(ip);
        else socketsByIp.set(ip, count - 1);
    });
});

const messages = {};
const roomHashes = {};
const roomSalts = {};

/* permanent default room: exists from boot, never pruned when empty */
messages[DEFAULT_ROOM] = [];
roomHashes[DEFAULT_ROOM] = OPENROOMHASH;
roomSalts[DEFAULT_ROOM] = OPENROOMSALT;

const socketsByName = new Map();
const socketsByIp = new Map();
let historyBytes = 0;
let historySequence = 0;

function socketClientIp (socket) {
    if(TRUST_PROXY) {
        let xff = socket.handshake && socket.handshake.headers && socket.handshake.headers["x-forwarded-for"];
        if(typeof xff === "string" && xff.length) {
            let parts = xff.split(",").map(s => s.trim()).filter(Boolean);
            if(parts.length) return parts[parts.length - 1];
        }
    }
    return (socket.handshake && socket.handshake.address) || "unknown";
}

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



const RATELIMITS = {
    message: { capacity: 10, refillPerSec: 5 },
    room: { capacity: 10, refillPerSec: 1 / 6 },
    name: { capacity: 5, refillPerSec: 1 / 6 },
    pubkey: { capacity: 5, refillPerSec: 1 / 6 }, 
    roominfo: { capacity: 10, refillPerSec: 1 / 6 }, 
    receipt: { capacity: 20, refillPerSec: 10 }, 
    
    filebegin: { capacity: 10, refillPerSec: 1 / 6 },
    /* Burst capacity covers two full 128MiB transfers (2048 chunks each);
       mobile browsers may throttle timers, so the client must not rely on
       paced setTimeout egress to stay under the bucket. */
    filechunk: { capacity: 4096, refillPerSec: 1024 },
    fileack: { capacity: 4096, refillPerSec: 2048 },
    filecancel: { capacity: 10, refillPerSec: 1 / 6 } 
};

const MAX_SERVER_HISTORY = envLimit("MECHAT_MAX_HISTORY", 500, 1, 100000);

const MAX_ROOM_HISTORY = envLimit("MECHAT_MAX_ROOM_HISTORY", 500, 1, 100000);

const MAX_ROOMS_PER_SOCKET = envLimit("MECHAT_MAX_ROOMS", 100, 1, 10000);
const MAX_ROOMS_GLOBAL = envLimit("MECHAT_MAX_GLOBAL_ROOMS", 1000, 1, 100000);
const MAX_HISTORY_BYTES = envLimit("MECHAT_MAX_HISTORY_BYTES", 256 * 1024 * 1024, 1024, 16 * 1024 * 1024 * 1024);
const MAX_SOCKETS = envLimit("MECHAT_MAX_SOCKETS", 2000, 1, 1000000);
const MAX_SOCKETS_PER_IP = envLimit("MECHAT_MAX_SOCKETS_PER_IP", 50, 1, 10000);
const MAX_BUFFERED_BYTES = envLimit("MECHAT_MAX_BUFFERED_BYTES", 16 * 1024 * 1024, 65536, 1024 * 1024 * 1024);
const MAX_RATE_BUCKETS = envLimit("MECHAT_MAX_RATE_BUCKETS", 4096, 16, 1000000);
const RATE_SWEEP_MS = 60000;
const bucketSweepTimer = setInterval(() => {
    let now = Date.now();
    for(let map of [historyBuckets, joinFailBuckets.ip, joinFailBuckets.room]) sweepBuckets(map, now);
}, RATE_SWEEP_MS);
bucketSweepTimer.unref();

const MAX_MESSAGE_HEX = 32836;


const MAX_FILE_BYTES = 128 * 1024 * 1024;
const FILE_CHUNK_HEX = 65536;
const MAX_FILE_CHUNK_HEX = 2 * FILE_CHUNK_HEX + 64;
const MAX_FILE_META_HEX = 2 * (2 + 4 * 128) + 64;
const MAX_FILE_SENDS_PER_SOCKET = 8;
const FILE_ID_RE = /^[0-9a-f]{64}$/;


/* Recently used entries stay hot; expired entries are swept periodically,
   not with an O(N) scan on every request. Every bucket map has a hard cap. */
function sweepBuckets (map, now) {
    for(let [key, bucket] of map) if(now - bucket.ts > 300000) map.delete(key);
    while(map.size > MAX_RATE_BUCKETS) map.delete(map.keys().next().value);
}

function boundedBucket (map, key, rule, now) {
    let bucket = map.get(key);
    if(bucket) map.delete(key); /* refresh LRU order */
    else bucket = { tokens: rule.capacity, ts: now };
    bucket.tokens = Math.min(rule.capacity, bucket.tokens + (now - bucket.ts) / 1000 * rule.refillPerSec);
    bucket.ts = now;
    map.set(key, bucket);
    while(map.size > MAX_RATE_BUCKETS) map.delete(map.keys().next().value);
    return bucket;
}

const HISTORY_RL = { capacity: 20, refillPerSec: 0.5 };
const historyBuckets = new Map();

function historyAllowed (ip) {
    let now = Date.now(),
        bucket = boundedBucket(historyBuckets, ip, HISTORY_RL, now),
        global = boundedBucket(historyBuckets, "*", HISTORY_RL, now);
    if(bucket.tokens < 1 || global.tokens < 1) return false;
    bucket.tokens -= 1;
    global.tokens -= 1;
    return true;
}


function hashEquals (stored, candidate) {
    if(typeof stored !== "string" || typeof candidate !== "string") return false;
    if(stored.length !== 64 || candidate.length !== 64) return false;
    return nodeCrypto.timingSafeEqual(Buffer.from(stored), Buffer.from(candidate));
}


/* IP bucket is looser than the room bucket on purpose: one IP probing
   many rooms is bounded at 20, but guessing against ONE room is bounded
   at 10 by the room bucket no matter how many IPs/sockets fan out */
const JOIN_FAIL_RL = {
    ip: { capacity: 20, refillPerSec: 1 / 6 },
    room: { capacity: 10, refillPerSec: 1 / 6 }
};
const joinFailBuckets = { ip: new Map(), room: new Map() };

function joinFailBucket (kind, key) {
    return boundedBucket(joinFailBuckets[kind], key, JOIN_FAIL_RL[kind], Date.now());
}

function joinFailAllowed (ip, room) {
    return joinFailBucket("ip", ip).tokens >= 1 &&
           joinFailBucket("ip", "*").tokens >= 1 &&
           joinFailBucket("room", room).tokens >= 1;
}

function recordJoinFailure (ip, room) {
    for(let [kind, key] of [["ip", ip], ["ip", "*"], ["room", room]]) {
        let bucket = joinFailBucket(kind, key);
        bucket.tokens = Math.max(0, bucket.tokens - 1);
    }
}

/* Client IP for socket joins: the last X-Forwarded-For entry only when a
   proxy hop is trusted (nginx appends the real peer there; the first entry
   is client-controlled), else the handshake peer address. */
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

    
    if(!p) return [];
    return [...p].map(socketId => io.sockets.sockets.get(socketId).name);
}


function getRooms () {
    let rooms = Object.keys(roomHashes).filter(room => room === DEFAULT_ROOM || io.sockets.adapter.rooms.has(room)).map(room => {
        let users = getUsersInRoom(room);
        if(room === DEFAULT_ROOM || users.length) return { room: room, hash: roomHashes[room] === OPENROOMHASH ? false : true, users: users };
    }).filter(Boolean).sort((a, b) => a.room < b.room ? -1 : a.room > b.room ? 1 : 0);

    return rooms;
}

function getRoom (room) {
    if(room.substring(0, 1) !== "#") return 0;
    if(roomHashes[room] === undefined) return 0;
    if(room === DEFAULT_ROOM || io.sockets.adapter.rooms.has(room)) return room;
    return 0;
}

function activeRoomCount () {
    let count = 0;
    for(let room of io.sockets.adapter.rooms.keys()) {
        /* Socket.IO also has one private adapter room per socket ID. */
        if(roomHashes[room] !== undefined) count++;
    }
    return count;
}

function messageBytes (packet) {
    return Buffer.byteLength(packet.message) + 160;
}

function trimRoomToBytes (room, target) {
    while(messages[room].length && historyBytes > target) {
        historyBytes -= messageBytes(messages[room][0]);
        messages[room].shift();
    }
}

function storeRoomMessage (room, packet) {
    let bytes = messageBytes(packet),
        fairShare = Math.max(bytes, Math.floor(MAX_HISTORY_BYTES / activeRoomCount()));
    /* Bound a busy room to a fair share before applying the aggregate cap,
       so it cannot silently erase every other active room's history. */
    let roomBytes = messages[room].reduce((sum, entry) => sum + messageBytes(entry), 0),
        roomTarget = Math.max(0, historyBytes - roomBytes + fairShare - bytes);
    trimRoomToBytes(room, roomTarget);
    while(historyBytes + bytes > MAX_HISTORY_BYTES) {
        let victim = null;
        for(let name of Object.keys(messages)) {
            if(name !== HOST && messages[name].length && (!victim || messages[name][0].storedAt < messages[victim][0].storedAt)) victim = name;
        }
        if(!victim) break;
        historyBytes -= messageBytes(messages[victim][0]);
        messages[victim].shift();
    }
    if(bytes > MAX_HISTORY_BYTES) return;
    Object.defineProperty(packet, "storedAt", { value: ++historySequence, enumerable: false });
    messages[room].push(packet);
    historyBytes += bytes;
    if(messages[room].length > MAX_ROOM_HISTORY) {
        historyBytes -= messageBytes(messages[room][0]);
        messages[room].shift();
    }
}

function pruneRoom (room) {
    if(room === DEFAULT_ROOM) return;
    if(messages[room]) {
        for(let packet of messages[room]) historyBytes -= messageBytes(packet);
        if(historyBytes < 0) historyBytes = 0;
    }
    delete messages[room];
    delete roomHashes[room];
    delete roomSalts[room];
}

function joinedRoomCount (socket) {
    /* the permanent default room does not eat into the user's room cap */
    let count = socket.joinedRooms.size;
    if(socket.joinedRooms.has(DEFAULT_ROOM)) count--;
    return count;
}

function ensureDefaultRoom (socket) {
    if(!socket.rooms.has(DEFAULT_ROOM)) socket.join(DEFAULT_ROOM);
    socket.joinedRooms.add(DEFAULT_ROOM);
}

function getSocketByName (name) {
    
    return socketsByName.get(name) || null;
}

function socketReady (socket, quiet) {
    if(socket.name && socket.name.length) return true;
    /* high-frequency file events must not spam the server tab when a
       reconnecting socket briefly emits before its name handshake */
    if(!quiet) socket.emit("message", createMessage({ type: 4, message: "*** you need to choose a name first ***" }));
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

    
    if(oldname && socketsByName.get(oldname) === socket) socketsByName.delete(oldname);
    socketsByName.set(name, socket);
    socket.name = name;
    result.success = true;
    result.message = createMessage({ message: "name set to [" + socket.name + "]" });
    next(result);

    console.log(result.message.message + " for socket: " + socket.id);

    if(socket.init) {
        socket.init = false;
        /* announce the connection before auto-joining the default room so
           any room notices for this socket always follow the connected one */
        broadcastMessage({ message: "[" + socket.name + "] connected" });
        ensureDefaultRoom(socket);
        return;
    }
    
    ensureDefaultRoom(socket);
    broadcastMessage({ message: "[" + oldname + "] renamed to [" + socket.name + "]" });
}


const P384_SPKI_PREFIX = Buffer.from("3076301006072a8648ce3d020106052b81040022036200", "hex");
const P384_VALIDATION_KEY = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" }).privateKey;
const P384_PUBLIC_BYTES = 97;



function validPubKey (pubKey) {
    if(!Array.isArray(pubKey) || pubKey.length !== P384_PUBLIC_BYTES ||
       pubKey[0] !== 4 || !pubKey.every(b => Number.isInteger(b) && b >= 0 && b <= 255)) return false;
    try {
        let peer = nodeCrypto.createPublicKey({
            key: Buffer.concat([P384_SPKI_PREFIX, Buffer.from(pubKey)]),
            format: "der",
            type: "spki"
        });
        /* OpenSSL validates the uncompressed point and its curve membership;
           P-384 has cofactor one, so no small-subgroup allowlist is needed. */
        let shared = nodeCrypto.diffieHellman({ privateKey: P384_VALIDATION_KEY, publicKey: peer });
        return shared.length === 48 && shared.some(b => b !== 0);
    }
    catch(ex) {
        return false;
    }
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
    res.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    next();
});


function validRoomFormat (room) {
    return room.match(/^#[a-z0-9-_.#+]{1,20}$/i);
}

app.set("json spaces", 2);
app.use(compress());

/* cache client side js */
app.locals.main       = fs.readFileSync(__dirname + "/js/client.js") +
                        fs.readFileSync(__dirname + "/js/util.js") +
                        fs.readFileSync(__dirname + "/js/crypto.js") +
                        fs.readFileSync(__dirname + "/js/ui.js") +
                        
                        fs.readFileSync(__dirname + "/js/files.js") +
                        
                        fs.readFileSync(__dirname + "/js/fx.js");

const ASSET_VERSION = nodeCrypto.createHash("sha256")
    .update(app.locals.main + fs.readFileSync(__dirname + "/css/app.css"))
    .digest("hex").slice(0, 12);
const INDEX_HTML = fs.readFileSync(__dirname + "/index.html", "utf8")
    .replace("/js/main.js", "/js/main.js?v=" + ASSET_VERSION)
    .replace("/css/app.css", "/css/app.css?v=" + ASSET_VERSION);

app.get("/favicon.ico", (req, res) => {
    res.set("Cache-Control", "public, max-age=31536000, immutable");
    res.type("image/x-icon");
    res.sendFile(__dirname + "/favicon.ico");
});
app.use("/css", express.static(__dirname + "/css"));

app.get("/", (req, res) => {
    res.set("Cache-Control", "no-cache, no-store, must-revalidate");
    res.type("html");
    res.send(INDEX_HTML);
});

app.get("/js/:file.js", (req, res, next) => {
    if(app.locals[req.params.file]) {
        res.set("Cache-Control", "no-cache, no-store, must-revalidate");
        res.type("application/javascript");
        res.send(app.locals[req.params.file]);
        return;
    }
    next();
});

app.get("/messages", (req, res) => {
    res.json({ messages: messages[HOST] });
});


app.get("/messages/:room", (req, res, next) => {
    let room = "#" + req.params.room;
    if(!getRoom(room)) return next(); /* no room -> 404 fallthrough */
    if(!historyAllowed(req.ip)) {
        res.status(429).json({ error: "too many history reads, slow down" });
        return;
    }
    let verifier = req.get("x-mechat-room-verifier") || req.get("x-room-verifier");
    if(hashEquals(roomHashes[room], verifier)) {
        res.json({ messages: messages[room] });
    }
    else next();
});


if(process.env.MECHAT_DEBUG_ROOMS) {
    app.get("/_debug/state", (req, res) => {
        res.json({
            rooms: Object.keys(messages), roomHashes: Object.keys(roomHashes),
            historyBytes: historyBytes, sockets: io.engine.clientsCount,
            historyBuckets: historyBuckets.size,
            joinIpBuckets: joinFailBuckets.ip.size, joinRoomBuckets: joinFailBuckets.room.size
        });
    });
}

io.on("connection", socket => {
    console.log("new socket connected: " + socket.id);

    socket.name = "";
    socket.pubKey = [];
    socket.init = true;
    socket.joinedRooms = new Set(); 
    socket.fileSends = new Map(); 
    socket.limits = {};
    socket.backpressureTimer = null;
    for(let kind of Object.keys(RATELIMITS)) socket.limits[kind] = { tokens: RATELIMITS[kind].capacity, ts: Date.now() };
    socket.backpressureTimer = setInterval(() => {
        let conn = socket.conn,
            transport = conn.transport,
            raw = transport && transport.socket,
            buffered = raw && typeof raw.bufferedAmount === "number" ? raw.bufferedAmount : 0;
        if(conn.writeBuffer.length > 256 || buffered > MAX_BUFFERED_BYTES) socket.disconnect(true);
    }, 5000);
    socket.backpressureTimer.unref();
    
    socket.emit("init", { version: VERSION, instance: START_TS });
    socket.emit("message", createMessage({ type: 7, message: "please enter a name to enable chat" }));
    
    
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
        if(typeof hash !== "string" || !/^[0-9a-f]{64}$/.test(hash)) {
            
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
        
        if(joinedRoomCount(socket) >= MAX_ROOMS_PER_SOCKET) {
            next({ success: false, message: createMessage({ type: 4, message: "*** too many rooms joined ***" }) });
            return;
        }
        if(getRoom(room)) {
            
            if(!joinFailAllowed(socketClientIp(socket), room)) {
                next({ success: false, message: createMessage({ type: 4, message: "*** too many failed joins for [" + room + "], slow down ***" }) });
                return;
            }
            if(!hashEquals(roomHashes[room], hash)) {
                recordJoinFailure(socketClientIp(socket), room);
                next({ success: false, message: createMessage({ type: 4, message: "*** invalid password for [" + room + "] ***" }) });
                return;
            }
            if(socket.rooms.has(room)) {
                if(room === DEFAULT_ROOM) {
                    /* auto-joined at login — replay history and succeed so
                       the client can create/select its #general tab */
                    socket.emit("messages", messages[room]);
                    next({ success: true, salt: roomSalts[room], message: createMessage({ message: "joined room [" + room + "]" }) });
                    return;
                }
                next({ success: false, message: createMessage({ type: 4, message: "*** [" + socket.name + "] is already in [" + room + "] ***" }) });
                return;
            }
            if(getUsersInRoom(room).includes(socket.name)) {
                next({ success: false, message: createMessage({ type: 4, message: "*** [" + socket.name + "] is already in [" + room + "] ***" }) });
                return;
            }
        } 
        else {
            if(activeRoomCount() >= MAX_ROOMS_GLOBAL) {
                next({ success: false, message: createMessage({ type: 4, message: "*** server room limit reached ***" }) });
                return;
            }
            messages[room] = [];
            roomHashes[room] = hash;
            
            roomSalts[room] = hash === OPENROOMHASH ? OPENROOMSALT
                : (typeof salt === "string" && /^[0-9a-f]{32}$/.test(salt))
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
            else if(room !== DEFAULT_ROOM) pruneRoom(room);
            return;
        }
        next({ success: false, message: createMessage({ type: 4, message: "*** user is not in room [" + room + "] ***" }) });
    });

    socket.on("message", message => {
        if(!socketReady(socket)) return;
        
        if(!message || typeof message !== "object") return;
        if(typeof message.message !== "string" || !message.message) return;
        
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

        
        let packet = {
            type: message.type,
            message: message.message,
            recipient: message.recipient,
            sender: socket.name,
            ts: (typeof message.ts === "string" && TIMESTAMP_RE.test(message.ts))
                ? message.ts : getFormattedUTCTimestamp()
        };
        if(message.messageid !== undefined) packet.messageid = message.messageid;

        if(message.recipient.substring(0, 1) === "#") {
            let room = getRoom(message.recipient);

            /* Membership is established by the authenticated join handshake;
               the verifier is not required on (or re-exposed with) every
               message once the socket is in the room. */
            if(room && socket.rooms.has(message.recipient)) {
                
                if(packet.type === 2 || packet.type === 3) {
                    storeRoomMessage(room, packet);
                    socket.nsp.to(room).emit("message", packet);
                }
            }
        }
        else {
            let recipient = getSocketByName(message.recipient);
            
            if(recipient && (packet.type === 1 || packet.type === 3)) {
                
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
        
        if(typeof receipt.messageid !== "string" || !MESSAGEID_RE.test(receipt.messageid)) return;
        if(typeof receipt.recipient !== "string" || !receipt.recipient.length ||
           receipt.recipient.length > 20 || !validNameFormat(receipt.recipient)) return;
        if(typeof receipt.sender !== "string") return;
        
        if(!rateAllowed(socket, "receipt")) return;
        let s = getSocketByName(receipt.sender);
        
        if(s) s.emit("receipt", { messageid: receipt.messageid, sender: socket.name, recipient: receipt.recipient });
    });

    

    socket.on("file:begin", meta => {
        if(!socketReady(socket)) return;
        if(!meta || typeof meta !== "object") return;
        let { to, id, size, blob, start } = meta;

        if(typeof to !== "string" || !to.length) return;
        if(typeof id !== "string" || !FILE_ID_RE.test(id)) return;
        if(!Number.isInteger(size) || size < 0 || size > MAX_FILE_BYTES) return;
        if(typeof blob !== "string" || blob.length % 2 !== 0 || blob.length > MAX_FILE_META_HEX || !/^[0-9a-f]*$/.test(blob)) return;
        if(start === undefined) start = 0;
        let totalChunks = Math.ceil(size / FILE_CHUNK_HEX);
        if(!Number.isInteger(start) || start < 0 || start > totalChunks) return;

        if(!socket.fileSends.has(id) && socket.fileSends.size >= MAX_FILE_SENDS_PER_SOCKET) {
            socket.emit("message", createMessage({ type: 4, message: "*** too many concurrent file sends (" + MAX_FILE_SENDS_PER_SOCKET + ") ***" }));
            return;
        }
        if(!rateAllowed(socket, "filebegin")) {
            socket.emit("message", createMessage({ type: 4, message: "*** starting too many file transfers, slow down ***" }));
            return;
        }

        let recipient = getSocketByName(to);
        if(!recipient) return;

        /* start > 0 is a client reconnect resume: the new socket's send
           state begins at the first unacknowledged chunk */
        if(size > 0 && start < totalChunks) socket.fileSends.set(id, { size: size, seq: start });
        let relay = { from: socket.name, id: id, size: size, blob: blob };
        if(meta.start !== undefined) relay.start = start;
        recipient.emit("file:begin", relay);
    });

    socket.on("file:chunk", chunk => {
        if(!socketReady(socket, true)) return;
        if(!chunk || typeof chunk !== "object") return;
        let { to, id, seq, ct } = chunk;

        if(typeof to !== "string" || !to.length) return;
        if(typeof id !== "string" || !FILE_ID_RE.test(id)) return;
        if(!Number.isInteger(seq) || seq < 0) return;
        if(typeof ct !== "string" || ct.length % 2 !== 0 || ct.length > MAX_FILE_CHUNK_HEX) return;

        if(!rateAllowed(socket, "filechunk")) {
            /* Abort explicitly instead of silently dropping and wedging
               the sender's strict-seq window. */
            socket.fileSends.delete(id);
            let recipient = getSocketByName(to);
            if(recipient) recipient.emit("file:cancel", { from: socket.name, id: id });
            socket.emit("message", createMessage({ type: 4, message: "*** file transfer rate limit exceeded — transfer cancelled ***" }));
            socket.emit("file:cancel", { from: HOST, id: id });
            return;
        }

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
        if(!socketReady(socket, true)) return;
        if(!ack || typeof ack !== "object") return;
        let { to, id, seq } = ack;

        if(typeof to !== "string" || !to.length) return;
        if(typeof id !== "string" || !FILE_ID_RE.test(id)) return;
        if(!Number.isInteger(seq) || seq < 0) return;
        if(!rateAllowed(socket, "fileack")) {
            let s = getSocketByName(to);
            if(s) {
                s.emit("message", createMessage({ type: 4, message: "*** file transfer rate limit exceeded — transfer cancelled ***" }));
                s.emit("file:cancel", { from: HOST, id: id });
            }
            return;
        }

        let s = getSocketByName(to);
        if(s) s.emit("file:ack", { from: socket.name, id: id, seq: seq });
    });

    socket.on("file:cancel", cancel => {
        if(!socketReady(socket, true)) return;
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
        clearInterval(socket.backpressureTimer);
        console.log("disconnect: " + socket.id);
        if(socket.name) {
            broadcastMessage({ message: "[" + socket.name + "] disconnected" });
            
            if(socketsByName.get(socket.name) === socket) socketsByName.delete(socket.name);
            delete socket.name;
            delete socket.pubKey;
        }
        
        for(let room of socket.joinedRooms) {
            if(room !== DEFAULT_ROOM && !io.sockets.adapter.rooms.has(room)) pruneRoom(room);
        }
        socket.joinedRooms.clear();
        socket.fileSends.clear();
        broadcastUsers();
        broadcastRooms();
    });

    socket.on("error", error => {
        /* Do not implicitly stringify attacker-controlled objects: an object
           with null toString/valueOf otherwise throws and exits the process. */
        console.log("socket error:", error);
    });
});


process.on("uncaughtException", err => {
    console.error("uncaught exception (failing closed):", err);
    process.exit(1);
});

server.listen(PORT, () => {
    // init here
    messages[HOST] = [];
    console.log("Express server started on port " + server.address().port);
});