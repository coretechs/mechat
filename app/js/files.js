

var FILES = {
    CHUNK: 65536,
    WINDOW: 16,
    MAX: 128 * 1024 * 1024,
    NAME_MAX: 128,
    MAX_RX: 4,
    RX_MAX_TOTAL: 256 * 1024 * 1024, 
    RX_STALL_MS: 120000,             
    ABORT_MS: 30000,
    target: null,
    tx: {}, /* id → { peer, file, name, size, blob, secret, seq, emitted, inflight, inflightSeqs, acked, timer, running, paused, needsResume, peerOffline, done } */
    rx: {}  /* id → { from, name, size, chunks, received, blob, secret, timer } */
};

var FILES_ID_RE = /^[0-9a-f]{64}$/;
var FILES_RX_QUEUES = new Map();

function filesRxEnqueue (id, handler) {
    /* Socket.IO can deliver begin immediately before the async user-list/ECDH
       update finishes. Keep the queue even when FILES.rx does not exist yet. */
    let previous = FILES_RX_QUEUES.get(id) || Promise.resolve(),
        current = previous.then(handler).catch(ex => {
            filesRxAbort(id, "*** file processing failed ***");
        }),
        tail = current.catch(() => {});
    FILES_RX_QUEUES.set(id, tail);
    tail.then(() => {
        if(FILES_RX_QUEUES.get(id) === tail) FILES_RX_QUEUES.delete(id);
    });
    return current;
}

/* --- crypto: file pad stream + chunk/meta envelopes -------------- */


async function filePad (fileId, tag, encKey, start, end) {
    let out = [],
        counter = start / 32, /* CHUNK and the framing are 32-aligned */
        blocks = Math.ceil((end - start) / 32),
        pending = [];
    for(let i = 0; i < blocks; i++) pending.push(sha256Hex(fileId + tag + (counter + i) + encKey));
    for(let block of await Promise.all(pending)) {
        for(let i = 0; i < block.length; i += 2) out.push(parseInt(block.slice(i, i + 2), 16));
    }
    return out;
}

async function fileEncrypt (bytes, fileId, tag, ctx, encKey, macKey, start) {
    let pad = await filePad(fileId, tag, encKey, start, start + bytes.length),
        out = [];

    for(let x = 0; x < bytes.length; x++) out[x] = bytes[x] ^ pad[x];
    let ctHex = byteArrToHex(out);
    return ctHex + await hmacSha256Hex(macKey, ctx + ctHex);
}

async function fileDecrypt (ctHex, fileId, tag, ctx, encKey, macKey, expectedLen, start) {
    if(typeof ctHex !== "string" || ctHex.length % 2 !== 0 || ctHex.length < 64) {
        throw new Error("Invalid chunk hex");
    }
    let all = hexToByteArr(ctHex),
        macBytes = all.splice(-32),
        ctHexPrefix = byteArrToHex(all),
        pad = await filePad(fileId, tag, encKey, start, start + all.length),
        out = [];

    let mac = await hmacSha256Hex(macKey, ctx + ctHexPrefix);
    if(macBytes.length !== 32 || !macEquals(macBytes, hexToByteArr(mac))) {
        throw new Error("Message authentication failed.");
    }
    for(let x = 0; x < all.length; x++) out[x] = all[x] ^ pad[x];
    if(out.length !== expectedLen) throw new Error("Chunk length mismatch");
    return out;
}

/* chunk/meta envelopes. The MAC ctx carries BOTH endpoints (from|to) and
   the file metadata (size/start) so the server cannot mutate them:
   the sender knows APP.name+peer, and the receiver gets `from` on the relay
   and knows APP.name, so both sides bind the same context. Encryption and
   MAC keys are independent HKDF subkeys of the pairwise secret. */
function fileChunkCtx (from, to, id, seq) {
    return "mechat-file-v3|chunk|" + from + "|" + to + "|" + id + "|" + seq + "|";
}
function fileMetaCtx (from, to, id, size, start) {
    return "mechat-file-v3|meta|" + from + "|" + to + "|" + id + "|" + size + "|" + start + "|";
}

async function fileEncryptChunk (bytes, id, seq, from, to, secret) {
    let keys = await contextKeys(secret);
    return fileEncrypt(bytes, id, "chunk", fileChunkCtx(from, to, id, seq),
        keys.fileChunkEnc, keys.fileChunkMac, seq * FILES.CHUNK);
}

async function fileDecryptChunk (ctHex, id, seq, from, to, secret, expectedLen) {
    let keys = await contextKeys(secret);
    return fileDecrypt(ctHex, id, "chunk", fileChunkCtx(from, to, id, seq),
        keys.fileChunkEnc, keys.fileChunkMac, expectedLen, seq * FILES.CHUNK);
}

/* meta blob: 2-byte length frame + UTF-8 filename, its own pad stream */
async function fileEncryptMeta (name, id, from, to, secret, size, start) {
    if(!Number.isInteger(size) || size < 0) throw new Error("Invalid file size");
    if(start === undefined) start = 0;
    if(!Number.isInteger(start) || start < 0) throw new Error("Invalid file start");
    let keys = await contextKeys(secret),
        nb = strToUTF8Arr(name),
        framed = [(nb.length >> 8) & 255, nb.length & 255].concat(nb);

    return fileEncrypt(framed, id, "meta", fileMetaCtx(from, to, id, size, start),
        keys.fileMetaEnc, keys.fileMetaMac, 0);
}

async function fileDecryptMeta (blob, id, from, to, secret, size, start) {
    if(typeof blob !== "string" || blob.length % 2 !== 0 || blob.length < 68 || blob.length > 1092) {
        throw new Error("Invalid meta blob");
    }
    if(!Number.isInteger(size) || size < 0) throw new Error("Invalid file size");
    if(start === undefined) start = 0;
    if(!Number.isInteger(start) || start < 0) throw new Error("Invalid file start");
    let keys = await contextKeys(secret),
        framed = await fileDecrypt(blob, id, "meta", fileMetaCtx(from, to, id, size, start),
            keys.fileMetaEnc, keys.fileMetaMac, blob.length / 2 - 32, 0),
        len = (framed[0] << 8) | framed[1];

    if(framed.length !== len + 2) throw new Error("Meta frame mismatch");
    return byteArrToUTF8Str(framed.slice(2));
}

/* --- filename sanitizing (sender picks, receiver re-sanitizes) --- */

function filesSanitize (name) {
    if(typeof name !== "string") name = "file";
    name = name.split(/[\\/]/).pop();             /* basename */
    name = name.replace(/[\x00-\x1f\x7f]/g, "");  /* control chars */
    return (name.trim().slice(0, FILES.NAME_MAX)) || "file";
}

function filesRandomId () {
    let bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    return byteArrToHex(bytes);
}

/* --- status lines (server tab, local only — not persisted) ------- */

function filesStatus (message, type) {
    processMessage({ type: type || 7, message: message });
}

/* File signaling is stateful per server socket. Emitting while the socket
   is down (or between reconnect and the name handshake) makes socket.io
   buffer the packets and flush them at reconnect — before the new socket
   has a name — which produces "choose a name" error storms and drops the
   transfer. Gate every file event on a live, named connection. */
function filesSocketUsable () {
    if(typeof APP === "undefined" || !APP.socket || !APP.socket.connected || !APP.named) return false;
    let engine = APP.socket.io && APP.socket.io.engine;
    /* emit() buffers packets if the ping already expired but close has not
       landed yet — treat that window as disconnected too */
    if(engine && typeof engine._hasPingExpired === "function" && engine._hasPingExpired()) return false;
    return true;
}

function filesReady () {
    return APP.ready === true && filesSocketUsable();
}

function filesEmit (event, payload) {
    if(!filesSocketUsable()) return false;
    APP.socket.emit(event, payload);
    return true;
}

function filesSize (n) {
    if(n < 1024) return n + " B";
    if(n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / 1024 / 1024).toFixed(1) + " MB";
}

/* --- indicators (rows in the registry) ---------------------------- */

function filesRow (name) {
    let rows = DOM.userList.querySelectorAll("span[data-name]");
    for(let i = 0; i < rows.length; i++) {
        if(rows[i].dataset.name === name) return rows[i];
    }
    return null;
}

function filesIndicator (name, cls) {
    let row = filesRow(name);
    if(!row) return null;
    let sel = "." + cls;
    let existing = row.parentNode.querySelector(sel);
    if(existing) return existing;
    let ind = document.createElement("span");
    ind.className = cls;
    row.parentNode.appendChild(ind);
    return ind;
}

function filesRenderAll () {
    /* re-applied after every updateUsers re-render. Keep active transfers
       across a peer's temporary disappearance (disconnect/reconnect) —
       the senders resume from the lowest unacked chunk and the receiver
       keeps its partial buffer until the stall timer expires. */
    let id;
    for(id in FILES.tx) {
        let t = FILES.tx[id];
        if(!filesRow(t.peer)) {
            t.peerOffline = true;
            t.paused = true;
            t.needsResume = true;
            continue;
        }
        if(t.peerOffline) {
            t.peerOffline = false;
            if(filesReady()) filesTxResume(id).catch(ex => filesTxAbort(id, "*** file resume failed ***"));
            else { t.paused = true; t.needsResume = true; }
        }
        filesRenderTx(id);
    }
    for(id in FILES.rx) {
        if(!filesRow(FILES.rx[id].from)) continue;
        filesRenderRx(id);
    }
}

function filesRenderTx (id) {
    let t = FILES.tx[id],
        ind = filesIndicator(t.peer, "fileIndTx");

    if(!ind) return;
    if(t.done) {
        ind.textContent = "⬆ UL ✓";
        ind.className = "fileIndTx fileIndDone";
        ind.onclick = null;
    }
    else {
        let total = filesChunks(t.size),
            sent = Math.min(t.emitted || 0, total);
        ind.textContent = "⬆ UL " + (total ? Math.floor(sent * 100 / total) : 100) + "%";
        ind.className = "fileIndTx";
        ind.title = "click to cancel";
        ind.onclick = function (e) {
            e.stopPropagation();
            filesTxCleanup(id, "*** file [" + t.name + "] cancelled ***", true);
        };
    }
}

function filesRenderRx (id) {
    let r = FILES.rx[id],
        ind = filesIndicator(r.from, "fileIndRx");

    if(!ind) return;
    if(r.blob) {
        ind.textContent = "⬇ DL " + filesSize(r.size);
        ind.className = "fileIndRx fileIndReady";
        ind.title = "click to save " + r.name;
        /* download, then clean up: the entry and the indicator both go —
           no stale ⬇ next to the name after the save */
        ind.onclick = function (e) {
            e.stopPropagation();
            filesDownload(r);
            delete FILES.rx[id];
            filesRemoveIndicators(r.from, "fileIndRx");
        };
    }
    else {
        ind.textContent = "⬇ DL " + (r.size ? Math.floor(r.received * 100 / r.size) : 100) + "%";
        ind.className = "fileIndRx";
        ind.title = "click to cancel";
        ind.onclick = function (e) {
            e.stopPropagation();
            filesRxCleanup(id, "*** file [" + r.name + "] from [" + r.from + "] cancelled ***", true);
        };
    }
}

function filesRemoveIndicators (name, cls) {
    let row = filesRow(name);
    if(!row) return;
    let ind = row.parentNode.querySelector("." + cls);
    if(ind) row.parentNode.removeChild(ind);
}

/* --- download ------------------------------------------------------ */

function filesDownload (r) {
    let url = URL.createObjectURL(r.blob),
        a = document.createElement("a");

    a.href = url;
    a.download = r.name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 30000);
}

/* --- sender -------------------------------------------------------- */

function filesChunks (size) {
    return Math.ceil(size / FILES.CHUNK);
}

function filesPick (name) {
    FILES.target = name;
    DOM.fileInput.value = "";
    DOM.fileInput.click();
}

async function filesSend (peer, file) {
    if(file.size > FILES.MAX) {
        filesStatus("*** file can not be larger than " + FILES.MAX + " bytes (" + filesSize(file.size) + ") ***", 4);
        return;
    }
    let secret = APP.secrets[peer];
    if(!validSecret(secret)) {
        filesStatus("*** no shared secret for [" + peer + "] yet ***", 4);
        return;
    }

    let name = filesSanitize(file.name),
        id = filesRandomId(),
        blob;

    try {
        blob = await fileEncryptMeta(name, id, APP.name, peer, secret, file.size, 0);
    }
    catch(ex) {
        filesStatus("*** file encryption failed — transfer aborted ***", 4);
        return;
    }

    FILES.tx[id] = {
        peer: peer, file: file, name: name, size: file.size, blob: blob,
        secret: secret, seq: 0, emitted: 0, inflight: 0, inflightSeqs: {},
        acked: {}, timer: null, running: false, paused: false,
        needsResume: false, peerOffline: false, done: false
    };
    /* do not emit while offline/re-authenticating; filesOnReady will send
       the begin + chunks once this socket has a name again */
    if(!filesRow(peer)) {
        FILES.tx[id].peerOffline = true;
        FILES.tx[id].paused = true;
        FILES.tx[id].needsResume = true;
    }

    filesStatus("⬆ sending [" + name + "] (" + filesSize(file.size) + ") to [" + peer + "]…");

    if(filesReady() && !FILES.tx[id].peerOffline) {
        if(!filesEmit("file:begin", { to: peer, id: id, size: file.size, blob: blob })) {
            FILES.tx[id].needsResume = true;
        }
        else {
            filesRenderTx(id);
            if(file.size === 0) { filesTxDone(id); return; }
            filesArmTimer(id);
            filesTxRun(id);
            return;
        }
    }
    else FILES.tx[id].needsResume = true;

    filesRenderTx(id);
}

/* Read a slice of the File; fall back to FileReader for older mobile
   browsers that lack Blob.arrayBuffer. */
function fileReadSlice (file, start, end) {
    let slice = file.slice(start, end);
    if(typeof slice.arrayBuffer === "function") return slice.arrayBuffer();
    return new Promise(function (resolve, reject) {
        let reader = new FileReader();
        reader.onload = function () { resolve(reader.result); };
        reader.onerror = function () { reject(reader.error); };
        reader.readAsArrayBuffer(slice);
    });
}

/* idle-ack timer: reset on every ack, so slow mobile transfers that keep
   making progress never hit the 30s timeout; cleared while disconnected */
function filesArmTimer (id) {
    let t = FILES.tx[id];
    if(!t) return;
    clearTimeout(t.timer);
    t.timer = setTimeout(function () {
        let cur = FILES.tx[id];
        if(!cur || cur.done) return;
        if(!filesReady()) return; /* paused on disconnect; resume re-arms */
        filesTxAbort(id, "*** no acks for 30s — transfer aborted ***");
    }, FILES.ABORT_MS);
}

/* Pause all outbound chunks when this client's socket drops. The server
   loses per-socket file send state on disconnect, so each live transfer
   must re-begin from its lowest unacked chunk after re-authentication. */
function filesOnDisconnect () {
    let id;
    for(id in FILES.tx) {
        let t = FILES.tx[id];
        clearTimeout(t.timer);
        t.timer = null;
        t.paused = true;
        t.needsResume = true;
    }
    /* pause receiver expiry too — a short phone reconnect while the sender
       is still streaming should not discard already received chunks */
    for(id in FILES.rx) {
        clearTimeout(FILES.rx[id].timer);
        FILES.rx[id].timer = null;
    }
    /* socket.io buffers emits made during disconnect and flushes them on
       connect before "init"/name handshake — scrub any stray file events */
    if(APP.socket && Array.isArray(APP.socket.sendBuffer)) {
        APP.socket.sendBuffer = APP.socket.sendBuffer.filter(function (p) {
            return !(p && Array.isArray(p.data) && typeof p.data[0] === "string" &&
                     p.data[0].indexOf("file:") === 0);
        });
    }
}

function filesOnReady () {
    if(!filesReady()) return;
    let id;
    for(id in FILES.rx) {
        let r = FILES.rx[id];
        if(r && !r.blob && !r.timer) filesRxArm(id);
    }
    for(id in FILES.tx) {
        let t = FILES.tx[id];
        if(!t || t.done || t.peerOffline) continue;
        if(t.needsResume || t.paused) filesTxResume(id).catch(ex => filesTxAbort(id, "*** file resume failed ***"));
        else filesTxRun(id);
    }
}

/* Resume a transfer from its first unacknowledged chunk. Re-begin tells
   the server the new socket's starting seq; the receiver keeps its partial
   buffer and re-acks duplicate chunks, so both sides converge. */
async function filesTxResume (id) {
    let t = FILES.tx[id];
    if(!t || t.done) return;
    if(!filesReady() || t.peerOffline) {
        t.paused = true;
        t.needsResume = true;
        return;
    }
    clearTimeout(t.timer);
    t.timer = null;
    if(t.resumePromise) {
        t.needsResume = true;
        return t.resumePromise;
    }
    let resumeGeneration = (t.resumeGeneration || 0) + 1;
    t.resumeGeneration = resumeGeneration;

    let total = filesChunks(t.size),
        resume = 0;
    while(resume < total && t.acked[resume]) resume++;
    /* resend everything at/after resume; clear any out-of-order ack marks
       so the re-acks from the receiver decrement the new window cleanly */
    for(let s = resume; s < total; s++) delete t.acked[s];

    t.seq = resume;
    t.inflight = 0;
    t.inflightSeqs = {};
    t.emitted = resume;
    t.paused = false;
    t.needsResume = false;

    if(resume >= total) {
        filesTxDone(id);
        return;
    }
    let pending = fileEncryptMeta(t.name, id, APP.name, t.peer, t.secret, t.size, resume);
    t.resumePromise = pending;
    let blob;
    try {
        blob = await pending;
        if(FILES.tx[id] !== t || t.done || t.resumeGeneration !== resumeGeneration) return;
        t.blob = blob;
    }
    catch(ex) {
        filesTxAbort(id, "*** file encryption failed — transfer aborted ***");
        return;
    }
    finally {
        if(t.resumePromise === pending) t.resumePromise = null;
    }
    if(FILES.tx[id] !== t || t.done || t.resumeGeneration !== resumeGeneration) return;
    if(!filesEmit("file:begin", {
        to: t.peer, id: id, size: t.size, blob: t.blob, start: resume
    })) {
        t.paused = true;
        t.needsResume = true;
        return;
    }
    filesRenderTx(id);
    filesArmTimer(id);
    filesTxRun(id);
}

/* Sequential pump with a bounded in-flight window. Reading each slice is
   async, which also yields to the event loop between chunks so mobile
   browsers can answer socket heartbeats. */
function filesTxRun (id) {
    let t = FILES.tx[id];
    if(!t || t.done) return;
    if(t.running) {
        t.pendingRun = true;
        return;
    }
    if(!filesReady() || t.peerOffline) {
        t.paused = true;
        t.needsResume = true;
        return;
    }

    t.running = true;
    t.paused = false;

    (async function () {
        try {
            while(FILES.tx[id] === t && !t.done) {
                if(!filesReady() || t.peerOffline) {
                    t.paused = true;
                    t.needsResume = true;
                    return;
                }
                let total = filesChunks(t.size);
                if(t.seq >= total) {
                    if(t.inflight === 0) filesTxDone(id);
                    return;
                }
                if(t.inflight >= FILES.WINDOW) return;

                let seq = t.seq,
                    start = seq * FILES.CHUNK,
                    end = Math.min(start + FILES.CHUNK, t.size),
                    buf;

                try {
                    buf = await fileReadSlice(t.file, start, end);
                }
                catch(ex) {
                    if(FILES.tx[id] === t) filesTxAbort(id, "*** file read failed — transfer aborted ***");
                    return;
                }
                if(FILES.tx[id] !== t || t.done) return;
                if(!filesReady() || t.peerOffline) {
                    t.paused = true;
                    t.needsResume = true;
                    return;
                }
                if(t.seq !== seq) return; /* resumed while this read was pending */

                let ct;
                try {
                    ct = await fileEncryptChunk(new Uint8Array(buf), id, seq, APP.name, t.peer, t.secret);
                }
                catch(ex) {
                    if(FILES.tx[id] === t) filesTxAbort(id, "*** file encryption failed — transfer aborted ***");
                    return;
                }
                if(FILES.tx[id] !== t || t.done) return;
                if(!filesReady() || t.peerOffline) {
                    t.paused = true;
                    t.needsResume = true;
                    return;
                }
                if(t.seq !== seq) return;

                t.seq = seq + 1;
                t.inflight++;
                t.inflightSeqs[seq] = true;
                t.emitted = Math.max(t.emitted || 0, t.seq);
                APP.socket.emit("file:chunk", { to: t.peer, id: id, seq: seq, ct: ct });
                filesRenderTx(id);
            }
        }
        finally {
            t.running = false;
            if(t.pendingRun && FILES.tx[id] === t && !t.done) {
                t.pendingRun = false;
                filesTxRun(id);
            }
        }
    })();
}

function filesTxDone (id) {
    let t = FILES.tx[id];
    if(!t) return;
    clearTimeout(t.timer);
    t.done = true;
    filesRenderTx(id);
    filesStatus("⬆ [" + t.name + "] sent to [" + t.peer + "] ✓", 5);
    setTimeout(function () {
        delete FILES.tx[id];
        filesRemoveIndicators(t.peer, "fileIndTx");
    }, 5000);
}

function filesTxCleanup (id, why, notify) {
    let t = FILES.tx[id];
    if(!t) return;
    clearTimeout(t.timer);
    delete FILES.tx[id];
    filesRemoveIndicators(t.peer, "fileIndTx");
    
    if(notify) filesEmit("file:cancel", { to: t.peer, id: id });
    if(why) filesStatus(why + " [" + t.peer + "]", 4);
}

function filesTxAbort (id, why) {
    filesTxCleanup(id, why, true);
}

function filesOnAck (ack) {
    if(!ack || typeof ack !== "object") return;
    let t = FILES.tx[ack.id];
    if(!t || ack.from !== t.peer) return;
    if(!Number.isInteger(ack.seq) || ack.seq < 0 || ack.seq >= filesChunks(t.size)) return;
    if(t.acked[ack.seq]) return;
    if(ack.seq >= t.seq) return; /* not sent yet on this connection */

    t.acked[ack.seq] = true;
    if(t.inflightSeqs[ack.seq]) {
        delete t.inflightSeqs[ack.seq];
        if(t.inflight > 0) t.inflight--;
    }
    if(t.done) return;

    filesArmTimer(ack.id);
    let total = filesChunks(t.size);
    if(t.seq >= total && t.inflight === 0) filesTxDone(ack.id);
    else filesTxRun(ack.id);
}

/* --- receiver ------------------------------------------------------ */

function filesRxComplete (id) {
    let r = FILES.rx[id],
        parts = [],
        total = filesChunks(r.size),
        i;

    clearTimeout(r.timer);
    for(i = 0; i < total; i++) {
        if(!r.chunks[i]) return; /* short — wait for the rest */
        parts.push(r.chunks[i]);
    }
    r.blob = new Blob(parts, { type: "application/octet-stream" });
    r.chunks = {}; /* free the per-chunk copies */
    filesRenderRx(id);
    filesStatus("⬇ [" + r.name + "] (" + filesSize(r.size) + ") from [" + r.from + "] received — click ⬇ next to their name to save", 5);
}


function filesRxArm (id) {
    let r = FILES.rx[id];
    if(!r) return;
    clearTimeout(r.timer);
    r.timer = setTimeout(function () {
        if(!filesSocketUsable()) { filesRxArm(id); return; }
        filesRxAbort(id, "*** no chunks for 120s — transfer expired ***");
    }, FILES.RX_STALL_MS);
}

function filesRxCleanup (id, why, notify) {
    let r = FILES.rx[id];
    if(!r) return;
    clearTimeout(r.timer);
    delete FILES.rx[id];
    filesRemoveIndicators(r.from, "fileIndRx");
    if(notify) filesEmit("file:cancel", { to: r.from, id: id });
    if(why) filesStatus(why + " [" + r.from + "]", 4);
}

function filesRxAbort (id, why) {
    filesRxCleanup(id, why, false);
}


function filesOnCancel (f) {
    if(!f || typeof f !== "object") return;
    if(typeof f.from !== "string" || !FILES_ID_RE.test(f.id)) return;
    if(FILES.tx[f.id]) filesTxCleanup(f.id, "*** file cancelled by [" + f.from + "] ***", false);
    else if(FILES.rx[f.id]) filesRxCleanup(f.id, "*** file from [" + f.from + "] cancelled ***", false);
}

async function filesOnBegin (f) {
    if(!f || typeof f !== "object") return;
    if(typeof f.from !== "string" || !FILES_ID_RE.test(f.id)) return;
    if(!Number.isInteger(f.size) || f.size < 0 || f.size > FILES.MAX) return;
    if(typeof f.blob !== "string") return;
    if(f.start !== undefined && (!Number.isInteger(f.start) || f.start < 0 || f.start > filesChunks(f.size))) return;
    let secret = APP.secrets[f.from];
    if(!validSecret(secret)) {
        let retries = f.keyRetries || 0;
        if(retries < 200) {
            await new Promise(resolve => setTimeout(resolve, 25));
            f.keyRetries = retries + 1;
            await filesOnBegin(f);
        }
        return;
    }
    let start = f.start === undefined ? 0 : f.start,
        name;
    try {
        name = filesSanitize(await fileDecryptMeta(f.blob, f.id, f.from, APP.name, secret, f.size, start));
    }
    catch(ex) {
        return; /* meta didn't authenticate under our secret or size/start was tampered — drop */
    }
    if(FILES.rx[f.id] && FILES.rx[f.id].from !== f.from) return;
    if(FILES.rx[f.id]) {
        /* retry/resume of a known transfer — keep the partial buffer */
        if(FILES.rx[f.id].size !== f.size) return;
        if(!FILES.rx[f.id].blob) filesRxArm(f.id);
        return;
    }
    /* resumed begin without local receive state (e.g. receiver reloaded):
       cannot fill the missing prefix, wait for the sender to time out */
    if(start > 0) return;
    if(Object.keys(FILES.rx).length >= FILES.MAX_RX) return;

    
    let total = 0;
    for(let rid in FILES.rx) total += FILES.rx[rid].size;
    if(total + f.size > FILES.RX_MAX_TOTAL) {
        filesStatus("*** incoming [" + f.from + "] exceeds the " + filesSize(FILES.RX_MAX_TOTAL) + " receive budget ***", 4);
        return;
    }

    FILES.rx[f.id] = {
        from: f.from, name: name, size: f.size,
        chunks: {}, received: 0, blob: null, secret: secret, timer: null
    };
    filesRenderRx(f.id);
    filesStatus("⬇ incoming [" + name + "] (" + filesSize(f.size) + ") from [" + f.from + "]…");

    if(f.size === 0) filesRxComplete(f.id);
    else filesRxArm(f.id);
}

async function filesOnChunk (f) {
    if(!f || typeof f !== "object") return;
    if(typeof f.from !== "string" || !FILES_ID_RE.test(f.id)) return;
    if(!Number.isInteger(f.seq) || f.seq < 0) return;
    if(typeof f.ct !== "string") return;

    let r = FILES.rx[f.id];
    if(!r || r.from !== f.from || r.blob) return;

    let expected = Math.min(FILES.CHUNK, r.size - f.seq * FILES.CHUNK);
    if(expected <= 0 || f.ct.length > expected * 2 + 64) {
        filesRxAbort(f.id, "*** file chunk past declared size ***");
        return;
    }

    if(r.chunks[f.seq]) {
        /* duplicate after a resume/retry: re-ack so the sender's window
           advances past chunks it already delivered before the drop */
        filesEmit("file:ack", { to: f.from, id: f.id, seq: f.seq });
        return;
    }

    let bytes;
    try {
        bytes = await fileDecryptChunk(f.ct, f.id, f.seq, f.from, APP.name, r.secret, expected);
    }
    catch(ex) {
        filesRxAbort(f.id, "*** file transfer from [" + f.from + "] failed authentication ***");
        return;
    }

    if(FILES.rx[f.id] !== r || r.blob) return; /* cancelled/replaced during await */
    r.chunks[f.seq] = new Uint8Array(bytes);
    r.received += bytes.length;
    filesRxArm(f.id); 
    filesEmit("file:ack", { to: f.from, id: f.id, seq: f.seq });

    if(r.received >= r.size) filesRxComplete(f.id);
    else filesRenderRx(f.id);
}

/* --- wire it up ---------------------------------------------------- */

APP.socket.on("file:begin", f => {
    if(f && typeof f.id === "string") filesRxEnqueue(f.id, () => filesOnBegin(f));
});
APP.socket.on("file:chunk", f => {
    if(f && typeof f.id === "string") filesRxEnqueue(f.id, () => filesOnChunk(f));
});
APP.socket.on("file:ack", filesOnAck);
APP.socket.on("file:cancel", f => {
    if(f && typeof f.id === "string") filesRxEnqueue(f.id, () => filesOnCancel(f));
});

/* indicator re-application: wrap the user-list update while preserving its
   async P-384 key-derivation completion for the socket listener. */
var filesUpdateUsers = updateUsers;
updateUsers = function (users) {
    return Promise.resolve(filesUpdateUsers(users)).then(filesRenderAll);
};
APP.socket.off("users", filesUpdateUsers);

/* the hidden file input (index.html) */
DOM.fileInput.onchange = function () {
    let file = this.files && this.files[0];
    if(!file || !FILES.target) return;
    filesSend(FILES.target, file).catch(ex => filesStatus("*** file encryption failed — transfer aborted ***", 4));
    FILES.target = null;
};