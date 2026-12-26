"use strict";

function getUser (name) {
    for(let i = 0; i < APP.users.length; i++) {
        if(APP.users[i].name === name) return name;
    }
    return null;
}

function getRoom (room) {
    if(room.substring(0, 1) !== "#") return null;
    for(let i = 0; i < APP.rooms.length; i++) {
        if(APP.rooms[i].room === room) return room;
    }
    return null;
}

/* task 13 / B-3: keys persist per name so fingerprints (and the TOFU
   cache) mean something across reloads. The signing scalar s is not
   stored — nothing reads it. Trade-off, stated: the private k rests in
   localStorage for the identity's lifetime. */
function loadKeys (name) {
    try {
        let keys = JSON.parse(localStorage.getItem("mechat.keys." + name));
        if(keys && Array.isArray(keys.p) && keys.p.length === 32 && Array.isArray(keys.k) && keys.k.length === 32) {
            return { p: keys.p, k: keys.k };
        }
    }
    catch(ex) {}
    return null;
}

function saveKeys (name, keys) {
    localStorage.setItem("mechat.keys." + name, JSON.stringify({ p: keys.p, k: keys.k }));
}

function setName (name) {
    APP.socket.emit("set name", name, function (result) {
        processMessage(result.message);
        if(result.success) {
            APP.keys = loadKeys(name) || generateKeys();
            saveKeys(name, APP.keys);
            APP.pubKey = APP.keys.p;
            computeSecrets();
            APP.name = name;
            setCookie("name", name, 1);
            APP.socket.emit("set pubkey", APP.pubKey, function (result) {
                processMessage(result.message);
                if(result.success) {
                    toggleName("name");
                }
            });
        }
    });
}

function processCommand (message) {
    let parsed = message.split(/[ ]+/).filter(Boolean);
    let command = parsed[0];
    let room = "", recipient = "", pass = "", action = "";

    /* task 12 / B-23: missing argument falls into the error branch
       instead of a TypeError on parsed[1] */
    if((command === "/join" || command === "/leave" || command === "/msg") && !parsed[1]) {
        processMessage({ type: 4, message: "error: invalid command or missing parameter" });
        return;
    }
    
    switch (command) {
        case "/join":
            room = parsed[1].substring(0, 1) !== "#" ? "#" + parsed[1] : parsed[1];
            pass = parsed[2] || "";

            if(room.length > APP.maxRoomLength) {
                processMessage({ type: 4, message: "error: room name can not be longer than " + (APP.maxRoomLength - 1) + " characters" });
                return;
            }
            /* task 15 / B-6: ask the server for the room's salt (stored, or
               null for a room we create), derive the room keys
               SYNCHRONOUSLY before the join emit — the server pushes
               history ahead of the ack, so an async derivation would race it.
               task 25 / A-1: an open room (no password) we create uses the
               FIXED salt so the open/locked flag stays a constant.
               task 31: deriveRoomKeys splits ONE PBKDF2 master into an
               encryption key (APP.roomKeys, never transmitted) and a wire
               verifier (APP.roomVerifiers, sent as `hash`) — the server
               never receives anything that decrypts room traffic. Keys are
               set before the ack (history races it) but restored on a
               failed join, so a wrong-password attempt can't clobber a
               working room. Plaintext password is not retained (was the
               dead APP.roomPasses store). */
            APP.socket.emit("room info", room, function (info) {
                let salt = (info && info.salt) || (pass === "" ? OPENROOMSALT : randomHexSalt()),
                    derived = deriveRoomKeys(pass, salt),
                    prevKey = APP.roomKeys[room],
                    prevVerifier = APP.roomVerifiers[room];
                APP.roomKeys[room] = derived.encKey;
                APP.roomVerifiers[room] = derived.verifier;
                APP.socket.emit("join room", room, APP.roomVerifiers[room], salt, function (result) {
                    if(result.success) {
                        setView("chat");
                        createTab(room, 2, true);
                    }
                    else if(prevKey === undefined) {
                        delete APP.roomKeys[room];
                        delete APP.roomVerifiers[room];
                    }
                    else {
                        APP.roomKeys[room] = prevKey;
                        APP.roomVerifiers[room] = prevVerifier;
                    }
                    processMessage(result.message);
                });
            });
            break;
        case "/leave":
            room = parsed[1].substring(0, 1) !== "#" ? "#" + parsed[1] : parsed[1];
            
            if(room.length > APP.maxRoomLength) {
                processMessage({ type: 4, message: "error: room name can not be longer than " + (APP.maxRoomLength - 1) + " characters" });
                return;
            }
            if(getRoom(room)) {
                delete APP.roomVerifiers[room];
                delete APP.roomKeys[room];
                delete APP.messages[room];
                APP.socket.emit("leave room", room, function (result) {
                    closeTab(room, false);
                    processMessage(result.message);
                });
            }
            break;
        case "/msg": 
            recipient = parsed[1];

            /* task 17 / A-3: slice after the command word — the old
               indexOf-from-0 matched a recipient inside "/msg" itself and
               corrupted the body ("/msg ms hi" sliced to "g ms hi") */
            let afterCommand = message.slice(parsed[0].length);
            message = afterCommand.slice(afterCommand.indexOf(recipient) + recipient.length).trim();

            /* sprinkle B-15 / N-4: cap by UTF-8 BYTE length, not chars —
               multibyte text past the server cap got a wire rejection
               instead of a clear local error */
            if(strToUTF8Arr(message).length > APP.maxMessageBytes) {
                processMessage({ type: 4, message: "error: message can not be longer than " + APP.maxMessageBytes + " bytes" });
                break;
            }

            if(message.length) {
                if(getUser(recipient)) {
                    setView("chat");
                    createTab(recipient, 1, true);
                    let messageId = getMessageId();
                    let m = {
                        type: 1,
                        message: encryptMessage(message, messageId, APP.secrets[recipient], recipient, 1),
                        messageid: messageId,
                        recipient: recipient
                    };
                    sendTo(m);
                }
                else if(getRoom(recipient)) {
                    setView("chat");
                    createTab(recipient, 2, true);
                    let messageId = getMessageId();
                    let m = {
                        type: 2,
                        message: encryptMessage(message, messageId, APP.roomKeys[recipient], recipient, 2),
                        messageid: messageId,
                        recipient: recipient,
                        /* task 31: wire hash is the verifier, not the key */
                        hash: APP.roomVerifiers[recipient]
                    };
                    sendTo(m);
                }
                else processMessage({ type: 4, message: "error: invalid or disconnected user/room" });
            }
            break;
        case "/me":
            action = message.slice(3).trim();
            recipient = APP.activeTab;
            if(action.length) {
                if(strToUTF8Arr(action).length > APP.maxMessageBytes) {
                    processMessage({ type: 4, message: "error: message can not be longer than " + APP.maxMessageBytes + " bytes" });
                    break;
                }
                /* task 14 / B-16 + N-5: /me is encrypted like every other
                   type — room: the room enc key, DM: the peer secret.
                   task 31: the room branch carries the verifier as the
                   wire hash; DMs carry none (the server ignores it). */
                let messageId = getMessageId();
                /* roomKeys can legitimately hold an open-room key (pass "")
                   — test with !== undefined, not || */
                let secret = APP.roomKeys[recipient] !== undefined ? APP.roomKeys[recipient] : APP.secrets[recipient];
                let m = {
                    type: 3,
                    message: encryptMessage(action, messageId, secret, recipient, 3),
                    messageid: messageId,
                    recipient: recipient
                };
                if(APP.roomKeys[recipient] !== undefined) m.hash = APP.roomVerifiers[recipient];
                sendTo(m);
            }
            break;
        default: processMessage({ type: 4, message: "error: invalid command or missing parameter" });
    }
}

function displayMessage (message) {
    DOM.messages.appendChild(message);
    DOM.messages.scrollTop = DOM.messages.scrollHeight;
}

function sendTo (message) {
    if(!message.message.length) return;
    APP.socket.emit("message", message);
}

function processMessage (message) {
    message.sender = message.sender || "server";
    message.recipient = message.recipient || "server";
    let tab = message.recipient.substring(0, 1) === "#" ? message.recipient : APP.name === message.sender ? message.recipient : message.sender;

    /* task 14: every encrypted type carries (recipient, type) into the MAC;
       the legacy path is gone by decision — no version field, no v1 branch,
       no `id` fallback (stored history dies with the deploy restart) */
    if(message.type === 1) {
        try {
            message.message = decryptMessage(message.message, message.messageid, APP.secrets[tab], message.recipient, message.type);
        }
        catch(ex) {
            /* task 17 / C-5: report and stop — the throw existed only to skip
               the render, and relied on socket.io absorbing it */
            processMessage({ type: 4, message: ex });
            return;
        }       
    }

    if(message.type === 2) {
        try {
            message.message = decryptMessage(message.message, message.messageid, APP.roomKeys[message.recipient], message.recipient, message.type);
        }
        catch(ex) {
            processMessage({ type: 4, message: ex });
            return;
        }       
    }

    if(message.type === 3) {
        try {
            let secret = APP.roomKeys[message.recipient] !== undefined ? APP.roomKeys[message.recipient] : APP.secrets[tab];
            message.message = decryptMessage(message.message, message.messageid, secret, message.recipient, message.type);
        }
        catch(ex) {
            processMessage({ type: 4, message: ex });
            return;
        }       
    }

    let msg = createMessage(message);
    createTab(tab, message.type, false);
    
    if(APP.activeTab !== tab) APP.blinkTab[tab] = true;
    if(message.sender !== APP.name) APP.blink = true;

    if(message.recipient === APP.name) {
        APP.socket.emit("receipt", { messageid: message.messageid, sender: message.sender, recipient: message.recipient });
    }

    /* task 17 / B-1 + C-6: the tab cache is an array of {id, html} entries
       capped at APP.maxMessageHistory (server-history parity). Own DMs are
       cached here now too — they used to ride in on the receipt path alone,
       so a receipt lost to an inactive tab lost the message for good.
       Receipts REPLACE by id (processReceipt); nothing appends twice. */
    APP.messages[tab] = APP.messages[tab] || [];
    APP.messages[tab].push({ id: message.messageid || null, html: msg.outerHTML });
    if(APP.messages[tab].length > APP.maxMessageHistory) APP.messages[tab].shift();
        
    if(APP.activeTab === tab || message.type > 3) {
        displayMessage(msg);    
    }
}

function processMessages (messages) {
    messages.forEach(function (message) {
        processMessage(message);
    });
}

function processReceipt (receipt) {
    /* task 17 / B-1: replace the cached entry's ✗ with ✓ by id instead of
       appending a second copy — and update the cache even when the message
       is not on screen (an inactive tab used to drop the update entirely).
       Key = receipt.recipient: the server relays receipts to receipt.sender,
       so the processing client is always the original sender and its tab is
       the peer (probe-verified — the browser check caught the swap). */
    let list = APP.messages[receipt.recipient], entry;
    if(list) {
        for(let i = 0; i < list.length; i++) {
            if(list[i].id === receipt.messageid) {
                entry = list[i];
                break;
            }
        }
        if(entry) entry.html = entry.html.replace("\u2717", "\u2713");
    }
    let r = document.getElementById(receipt.messageid);
    if(r) {
        //set checkmark
        r.innerHTML = "&#10003;";
    }
}

function connect () {
    DOM.chatServer.textContent = location.hostname;
    DOM.connIndicator.className = "connected";
}

function disconnect () {
    DOM.chatServer.textContent = "disconnected";
    DOM.connIndicator.className = "disconnected";
}

function initSocket (data) {
    if(APP.instance && APP.instance !== data.instance) {
        APP.socket.disconnect();
        location.reload();
        return;
    }
    APP.version = data.version;
    APP.instance = data.instance;

    if(APP.name) setName(APP.name);
}

function init () {
    window.onclick = function () { APP.blink = false; };
    window.onkeydown = function () { APP.blink = false; };
    window.onmouseover = function () { APP.blink = false; };

    createServerTab();
}

const APP = {
    version: 0,
    instance: 0,
    name: getCookie("name") || "",
    socket: io(location.protocol + "//" + location.hostname + ":" + location.port),
    users: [],
    rooms: [],
    maxNameLength: 20,
    maxRoomLength: 21,
    maxMessageLength: 16384,
    maxMessageBytes: 16384,
    maxMessageHistory: 500, /* task 17 / C-6: per-tab cache cap, server parity */
    activeTab: "",
    blink: false,
    blinkTab: {},
    messages: {},
    roomVerifiers: {}, /* task 31: wire-only verifiers; APP.roomKeys holds enc keys */
    roomKeys: {},
    keys: {},
    secrets: {}
};

const DOM = {
    myName: document.getElementById("myName"),
    logout: document.getElementById("logout"),
    nameInput: document.getElementById("nameInput"),
    chatServer: document.getElementById("chatServer"),
    connIndicator: document.getElementById("connIndicator"),
    tabs: document.getElementById("tabs"),
    chatInputArea: document.getElementById("chatInputArea"),
    chatInput: document.getElementById("chatInput"),
    messages: document.getElementById("messages"),
    userList: document.getElementById("userList"),
    roomList: document.getElementById("roomList"),
    fileInput: document.getElementById("fileInput"), /* task 21 */
    backToList: document.getElementById("backToList"), /* task 29 */
};

APP.socket.on("connect", connect);
APP.socket.on("init", initSocket);
APP.socket.on("users", updateUsers);
APP.socket.on("rooms", updateRooms);
APP.socket.on("message", processMessage);
APP.socket.on("messages", processMessages);
APP.socket.on("receipt", processReceipt);
APP.socket.on("disconnect", disconnect);

DOM.nameInput.onkeydown = function (e) {
    if(e.key === "Escape") {
        toggleName("name");
        return;
    }
    if(e.key !== "Enter") {
        return;
    }
    e.preventDefault();

    if(APP.name === this.value) toggleName("name");
    else setName(this.value);
};

DOM.nameInput.onkeyup = function (e) {
    if(this.value.length > APP.maxNameLength) {
        this.value = this.value.slice(0, APP.maxNameLength);
    }
};

DOM.nameInput.onblur = () => {
    toggleName("name");
};

DOM.chatInput.onkeydown = function (e) {
    if(e.key !== "Enter") {
        return;
    }
    e.preventDefault();
    if(!APP.name.length) {
        processMessage({ type: 4, message: "*** you need to choose a name first ***" });
        return;
    }
    if(this.value.substring(0, 1) === "/") processCommand(this.value);
    else {
        processCommand("/msg " + APP.activeTab + " " + this.value);
    }
    this.value = "";
};

DOM.chatInput.onkeyup = function (e) {
    if(this.value.length > APP.maxMessageLength) {
        this.value = this.value.slice(0, APP.maxMessageLength);
    }
};

DOM.myName.onclick = function (e) {
    toggleName("input");
};

/* task 29: mobile chat view → back to the registry list */
DOM.backToList.onclick = function () { setView("list"); };

/* task 13 / B-3 + decision owner: logout clears the whole identity — name
   cookie, stored keys, fingerprint cache — so a fresh login under the same
   name doesn't trip its own TOFU warnings. No confirm: room passwords are
   in-memory-only already (lost on any reload), so a misclick is no worse
   than today's F5. */
DOM.logout.onclick = function (e) {
    e.preventDefault();
    localStorage.removeItem("mechat.fp");
    localStorage.removeItem("mechat.keys." + APP.name);
    setCookie("name", "", -1);
    location.reload();
};

// main timer
setInterval(function () {
    if(APP.blink) {
        document.title = "";
        /* task 17 / C-1: a function, not a string-eval'd setTimeout */
        setTimeout(function () { document.title = "mechat.io"; }, 500);
    }
    Object.keys(APP.blinkTab).forEach(function (name) {
        if(APP.blinkTab[name] === true) {
            let t = document.getElementById(name + "_tab");
            if(!t) return;
            t.firstElementChild.style.opacity = 0.5;
            setTimeout(function () {
                t.firstElementChild.style.opacity = 1;
            }, 500);    
        }
    });
}, 1000);

init();

