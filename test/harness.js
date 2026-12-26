"use strict";

/* Shared harness: spawn the real server (app/server.js) and hand back the
   base url + a clean shutdown. Each test file gets its own port; the port is
   passed through NODE_CONFIG (node-config inline override) so the untouched
   app/server.js picks it up. */

const { spawn } = require("child_process");
const path = require("path");
const { createHmac, pbkdf2Sync } = require("node:crypto");

/* task 31: node mirror of client deriveRoomKeys (crypto.js) — PBKDF2 master,
   then HKDF extract (empty salt) + single-block expand, over the RAW master
   bytes. Cross-checked against the shipped client code in
   test/security.test.js; test files use these instead of re-deriving. */
function hkdfHex (masterHex, info) {
    let prk = createHmac("sha256", "").update(Buffer.from(masterHex, "hex")).digest();
    return createHmac("sha256", prk).update(info + "\x01").digest("hex");
}
function roomKeys (pass, saltHex) {
    let master = pbkdf2Sync(pass, Buffer.from(saltHex, "hex"), 50000, 32, "sha256").toString("hex");
    return {
        encKey: hkdfHex(master, "mechat-room-enc-v1"),
        verifier: hkdfHex(master, "mechat-room-auth-v1")
    };
}
const roomEncKey = (pass, saltHex) => roomKeys(pass, saltHex).encKey;
const roomVerifier = (pass, saltHex) => roomKeys(pass, saltHex).verifier;
const OPENROOMSALT = "0".repeat(32);
const OPENROOMHASH = roomVerifier("", OPENROOMSALT);

const ROOT = path.join(__dirname, "..");
const PORT = require(path.join(ROOT, "config/test.json")).port;

function startServer (port = PORT) {
    return new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ["app/server.js"], {
            cwd: ROOT,
            env: { ...process.env, NODE_CONFIG: JSON.stringify({ env: "test", port }) },
            stdio: ["ignore", "pipe", "pipe"]
        });

        let out = "";
        const fail = (err) => {
            child.kill("SIGKILL");
            reject(new Error("server failed to start:\n" + out + "\n" + err));
        };

        const timer = setTimeout(() => fail(new Error("timeout waiting for startup line")), 10000);
        child.stdout.on("data", chunk => {
            out += chunk;
            if(out.includes("Express server started")) {
                clearTimeout(timer);
                resolve({
                    child,
                    port,
                    base: "http://localhost:" + port,
                    stop () {
                        return new Promise(res => {
                            child.once("exit", res);
                            child.kill("SIGTERM");
                        });
                    }
                });
            }
        });
        child.stderr.on("data", chunk => { out += chunk; });
        child.on("exit", code => { if(code !== 0 && code !== null) fail(new Error("exited with code " + code)); });
    });
}

function connect (server) {
    const io = require("socket.io-client");
    return io(server.base, { "force new connection": true, reconnection: false });
}

/* Emit with ack, resolved as a promise. */
function ack (socket, event, ...args) {
    return new Promise(resolve => socket.emit(event, ...args, resolve));
}

/* Resolve on next occurrence of `event`, with a timeout guard. */
function nextEvent (socket, event, timeoutMs = 5000) {
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
            socket.off(event, handler);
            reject(new Error("timeout waiting for event '" + event + "'"));
        }, timeoutMs);
        function handler (data) {
            clearTimeout(timer);
            resolve(data);
        }
        socket.once(event, handler);
    });
}

/* Connect a client, wait for its init event, set a name (and wait for the
   set-name ack). Returns the socket. */
async function namedClient (server, name) {
    const socket = connect(server);
    await nextEvent(socket, "init");
    const result = await ack(socket, "set name", name);
    if(!result.success) throw new Error("set name failed for '" + name + "': " + JSON.stringify(result));
    return socket;
}

module.exports = { startServer, connect, ack, nextEvent, namedClient, PORT, ROOT, roomKeys, roomEncKey, roomVerifier, OPENROOMSALT, OPENROOMHASH };