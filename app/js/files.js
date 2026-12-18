/* ============================================================
   files.js — task 21: peer-to-peer file transfer
   The 📎 icon beside a registry name picks a file; the server
   relays file:begin / file:chunk / file:ack and stamps `from`;
   everything else is E2E like a DM: the same counter-based
   block cipher (H(fileId ‖ tag ‖ counter ‖ secret) XOR stream,
   HMAC-SHA256 per chunk, constant-time compare), chunked at
   64KiB with a 16-deep ack window. Receiver buffers in memory,
   MAC-verifies before decrypt, and turns a clickable indicator
   into a download. Loaded after ui.js, before fx.js (DG-6).
   ============================================================ */

var FILES = {
    CHUNK: 65536,
    WINDOW: 16,
    MAX: 50 * 1024 * 1024,
    NAME_MAX: 128,
    MAX_RX: 4,
    RX_MAX_TOTAL: 100 * 1024 * 1024, /* task 25 / A-6: aggregate rx cap */
    RX_STALL_MS: 120000,             /* task 25 / A-6: rx stall abort */
    ABORT_MS: 30000,
    target: null,
    tx: {}, /* id → { peer, file, name, size, seq, inflight, timer, tail, ackSeen } */
    rx: {}  /* id → { from, name, size, chunks, received, blob, secret, timer } */
};

var FILES_ID_RE = /^[0-9a-f]{64}$/;

/* --- crypto: file pad stream + chunk/meta envelopes -------------- */

/* pad stream for one transfer: block k = H(fileId ‖ tag ‖ k ‖ secret).
   tag splits "chunk" from "meta" — one shared stream would let a sender
   who chose the filename XOR out the first bytes of its own file
   (pad reuse across two messages with a known plaintext). start/end are
   byte offsets into the FILE: chunk seq s pads from s*CHUNK, so every
   chunk of a transfer gets a distinct slice of one continuous stream.
   Push-based (no concat in the loop — the task-17 A-1 O(n²) trap). */
function filePad (fileId, tag, secret, start, end) {
    let out = [],
        counter = start / 32; /* CHUNK and the framing are 32-aligned */

    while(out.length < end - start) {
        let block = sha256.hex(fileId + tag + counter + secret);
        for(let i = 0; i < block.length; i += 2) out.push(parseInt(block.slice(i, i + 2), 16));
        counter++;
    }
    return out;
}

function fileEncrypt (bytes, fileId, tag, ctx, secret, start) {
    let pad = filePad(fileId, tag, secret, start, start + bytes.length),
        out = [];

    for(let x = 0; x < bytes.length; x++) out[x] = bytes[x] ^ pad[x];
    let ctHex = byteArrToHex(out);
    return ctHex + sha256.hmac(secret, ctx + ctHex);
}

function fileDecrypt (ctHex, fileId, tag, ctx, secret, expectedLen, start) {
    if(typeof ctHex !== "string" || ctHex.length % 2 !== 0 || ctHex.length < 64) {
        throw new Error("Invalid chunk hex");
    }
    let all = hexToByteArr(ctHex),
        macBytes = all.splice(-32),
        ctHexPrefix = byteArrToHex(all),
        pad = filePad(fileId, tag, secret, start, start + all.length),
        out = [];

    let mac = sha256.hmac(secret, ctx + ctHexPrefix);
    if(macBytes.length !== 32 || !macEquals(macBytes, hexToByteArr(mac))) {
        throw new Error("Message authentication failed.");
    }
    for(let x = 0; x < all.length; x++) out[x] = all[x] ^ pad[x];
    if(out.length !== expectedLen) throw new Error("Chunk length mismatch");
    return out;
}

/* chunk/meta envelopes. The MAC ctx carries BOTH endpoints (from|to):
   the sender knows APP.name+peer, the receiver gets `from` on the relay
   and knows APP.name — a ctx keyed on one side's variable alone (the
   first cut used `to` only) mismatches on the other and every envelope
   silently fails MAC. */
function fileChunkCtx (from, to, id, seq) { return from + "|file-chunk|" + to + "|" + id + "|" + seq + "|"; }
function fileMetaCtx (from, to, id) { return from + "|file-meta|" + to + "|" + id + "|"; }

function fileEncryptChunk (bytes, id, seq, from, to, secret) {
    return fileEncrypt(bytes, id, "chunk", fileChunkCtx(from, to, id, seq), secret, seq * FILES.CHUNK);
}

function fileDecryptChunk (ctHex, id, seq, from, to, secret, expectedLen) {
    return fileDecrypt(ctHex, id, "chunk", fileChunkCtx(from, to, id, seq), secret, expectedLen, seq * FILES.CHUNK);
}

/* meta blob: 2-byte length frame + UTF-8 filename, its own pad stream */
function fileEncryptMeta (name, id, from, to, secret) {
    let nb = strToUTF8Arr(name),
        framed = [(nb.length >> 8) & 255, nb.length & 255].concat(nb);

    return fileEncrypt(framed, id, "meta", fileMetaCtx(from, to, id), secret, 0);
}

function fileDecryptMeta (blob, id, from, to, secret) {
    if(typeof blob !== "string" || blob.length % 2 !== 0 || blob.length < 68 || blob.length > 1092) {
        throw new Error("Invalid meta blob");
    }
    let framed = fileDecrypt(blob, id, "meta", fileMetaCtx(from, to, id), secret, blob.length / 2 - 32, 0),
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
    /* re-applied after every updateUsers re-render. A transfer whose peer
       row is gone is dropped silently — the row IS the indicator's home,
       and the peer name is the transfer's route: no row, no transfer. */
    let id;
    for(id in FILES.tx) {
        let t = FILES.tx[id];
        if(!filesRow(t.peer)) {
            clearTimeout(t.timer);
            /* task 25 / A-3c: tell the peer (and free the server's send
               slot) — the row IS the route, but the cancel is what releases
               the transfer on both ends */
            APP.socket.emit("file:cancel", { to: t.peer, id: id });
            delete FILES.tx[id];
        }
        else filesRenderTx(id);
    }
    for(id in FILES.rx) {
        if(!filesRow(FILES.rx[id].from)) {
            clearTimeout(FILES.rx[id].timer);
            delete FILES.rx[id];
        }
        else filesRenderRx(id);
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
            sent = Math.min(t.seq, total);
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

function filesSend (peer, file) {
    if(file.size > FILES.MAX) {
        filesStatus("*** file can not be larger than " + FILES.MAX + " bytes (" + filesSize(file.size) + ") ***", 4);
        return;
    }
    let secret = APP.secrets[peer];
    if(secret === undefined) {
        filesStatus("*** no shared secret for [" + peer + "] yet ***", 4);
        return;
    }

    let name = filesSanitize(file.name),
        id = filesRandomId();

    FILES.tx[id] = {
        peer: peer, file: file, name: name, size: file.size,
        secret: secret, seq: 0, inflight: 0, timer: null, tail: Promise.resolve(), done: false,
        ackSeen: {} /* task 25 / A-7: one decrement per seq, ever */
    };

    APP.socket.emit("file:begin", {
        to: peer, id: id, size: file.size,
        blob: fileEncryptMeta(name, id, APP.name, peer, secret)
    });
    filesStatus("⬆ sending [" + name + "] (" + filesSize(file.size) + ") to [" + peer + "]…");
    filesRenderTx(id);
    filesPump(id);
}

function filesPump (id) {
    let t = FILES.tx[id],
        total = filesChunks(t.size);

    function step () {
        while(t.inflight < FILES.WINDOW && t.seq < total) {
            let seq = t.seq++,
                start = seq * FILES.CHUNK,
                end = Math.min(start + FILES.CHUNK, t.size);

            t.inflight++;
            /* chained so emits keep seq order on the wire (the server
               enforces strict in-order seq per transfer) */
            t.tail = t.tail.then(function () {
                return t.file.slice(start, end).arrayBuffer();
            }).then(function (buf) {
                if(!FILES.tx[id]) return; /* aborted while reading */
                let ct = fileEncryptChunk(new Uint8Array(buf), id, seq, APP.name, t.peer, t.secret);
                APP.socket.emit("file:chunk", { to: t.peer, id: id, seq: seq, ct: ct });
            }).catch(function () {
                /* read failure: the stall timer aborts the transfer */
            });
        }
        filesArmTimer(id);
    }

    function filesArmTimer (id) {
        let t = FILES.tx[id];
        if(!t) return;
        clearTimeout(t.timer);
        t.timer = setTimeout(function () { filesTxAbort(id, "*** no acks for 30s — transfer aborted ***"); }, FILES.ABORT_MS);
    }

    t.step = step;
    step();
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
    /* notify: the peer's rx entry dies on the relayed file:cancel — and the
       server frees this socket's send slot on ANY file:cancel from the owner
       (task 25 / A-3c), so aborts must notify too */
    if(notify) APP.socket.emit("file:cancel", { to: t.peer, id: id });
    if(why) filesStatus(why + " [" + t.peer + "]", 4);
}

function filesTxAbort (id, why) {
    filesTxCleanup(id, why, true);
}

function filesOnAck (ack) {
    if(!ack || typeof ack !== "object") return;
    let t = FILES.tx[ack.id];
    if(!t || ack.from !== t.peer) return;
    /* task 25 / A-7: window + uniqueness — a peer spamming acks can neither
       drive inflight to 0 (false done / extra pumping) nor ack outside the
       16-deep window behind/ahead of the send cursor */
    if(t.ackSeen[ack.seq]) return;
    t.ackSeen[ack.seq] = true;
    if(ack.seq >= t.seq || ack.seq < t.seq - FILES.WINDOW - 2) return;
    if(t.inflight > 0) t.inflight--;
    if(t.done) return;

    let total = filesChunks(t.size);
    if(t.seq >= total && t.inflight === 0) filesTxDone(ack.id);
    else t.step();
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

/* task 25 / A-6: a peer that begins and trickles must not pin memory
   forever — rx mirrors the tx stall timer (generous: 120s) */
function filesRxArm (id) {
    let r = FILES.rx[id];
    if(!r) return;
    clearTimeout(r.timer);
    r.timer = setTimeout(function () {
        filesRxAbort(id, "*** no chunks for 120s — transfer expired ***");
    }, FILES.RX_STALL_MS);
}

function filesRxCleanup (id, why, notify) {
    let r = FILES.rx[id];
    if(!r) return;
    clearTimeout(r.timer);
    delete FILES.rx[id];
    filesRemoveIndicators(r.from, "fileIndRx");
    if(notify) APP.socket.emit("file:cancel", { to: r.from, id: id });
    if(why) filesStatus(why + " [" + r.from + "]", 4);
}

function filesRxAbort (id, why) {
    filesRxCleanup(id, why, false);
}

/* task 22: a transfer id is owned by exactly one side as tx and the other
   as rx — one handler, both maps. Late chunks for a cancelled id fall
   out of filesOnChunk/filesOnAck (no entry, no action). */
function filesOnCancel (f) {
    if(!f || typeof f !== "object") return;
    if(typeof f.from !== "string" || !FILES_ID_RE.test(f.id)) return;
    if(FILES.tx[f.id]) filesTxCleanup(f.id, "*** file cancelled by [" + f.from + "] ***", false);
    else if(FILES.rx[f.id]) filesRxCleanup(f.id, "*** file from [" + f.from + "] cancelled ***", false);
}

function filesOnBegin (f) {
    if(!f || typeof f !== "object") return;
    if(typeof f.from !== "string" || !FILES_ID_RE.test(f.id)) return;
    if(!Number.isInteger(f.size) || f.size < 0 || f.size > FILES.MAX) return;
    if(typeof f.blob !== "string") return;
    if(FILES.rx[f.id]) return; /* duplicate begin */
    if(Object.keys(FILES.rx).length >= FILES.MAX_RX) return;

    /* task 25 / A-6: aggregate cap — MAX_RX × MAX alone pins 200MB */
    let total = 0;
    for(let rid in FILES.rx) total += FILES.rx[rid].size;
    if(total + f.size > FILES.RX_MAX_TOTAL) {
        filesStatus("*** incoming [" + f.from + "] exceeds the " + filesSize(FILES.RX_MAX_TOTAL) + " receive budget ***", 4);
        return;
    }

    let secret = APP.secrets[f.from];
    if(secret === undefined) return;

    let name;
    try {
        name = filesSanitize(fileDecryptMeta(f.blob, f.id, f.from, APP.name, secret));
    }
    catch(ex) {
        return; /* meta didn't authenticate under our secret — drop */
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

function filesOnChunk (f) {
    if(!f || typeof f !== "object") return;
    if(typeof f.from !== "string" || !FILES_ID_RE.test(f.id)) return;
    if(!Number.isInteger(f.seq) || f.seq < 0) return;
    if(typeof f.ct !== "string") return;

    let r = FILES.rx[f.id];
    if(!r || r.from !== f.from || r.blob) return;
    if(r.chunks[f.seq]) return; /* duplicate */

    let expected = Math.min(FILES.CHUNK, r.size - f.seq * FILES.CHUNK);
    if(expected <= 0 || f.ct.length > expected * 2 + 64) {
        filesRxAbort(f.id, "*** file chunk past declared size ***");
        return;
    }

    let bytes;
    try {
        bytes = fileDecryptChunk(f.ct, f.id, f.seq, f.from, APP.name, r.secret, expected);
    }
    catch(ex) {
        filesRxAbort(f.id, "*** file transfer from [" + f.from + "] failed authentication ***");
        return;
    }

    r.chunks[f.seq] = new Uint8Array(bytes);
    r.received += bytes.length;
    filesRxArm(f.id); /* task 25 / A-6: each chunk re-arms the stall timer */
    APP.socket.emit("file:ack", { to: f.from, id: f.id, seq: f.seq });

    if(r.received >= r.size) filesRxComplete(f.id);
    else filesRenderRx(f.id);
}

/* --- wire it up ---------------------------------------------------- */

APP.socket.on("file:begin", filesOnBegin);
APP.socket.on("file:chunk", filesOnChunk);
APP.socket.on("file:ack", filesOnAck);
APP.socket.on("file:cancel", filesOnCancel);

/* indicator re-application: updateUsers is registered on the socket with
   the ORIGINAL reference (client.js top level) — rebind + re-register,
   the fx.js LESSONS pattern */
var filesUpdateUsers = updateUsers;
updateUsers = function (users) {
    filesUpdateUsers(users);
    filesRenderAll();
};
APP.socket.off("users", filesUpdateUsers);
APP.socket.on("users", updateUsers);

/* the hidden file input (index.html) */
DOM.fileInput.onchange = function () {
    let file = this.files && this.files[0];
    if(!file || !FILES.target) return;
    filesSend(FILES.target, file);
    FILES.target = null;
};