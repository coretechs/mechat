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


function loadKeys (name) {
    try {
        let keys = JSON.parse(localStorage.getItem("mechat.keys." + name));
        if(keys && validPeerPubKey(keys.p) && validPrivateJwk(keys.k)) {
            return { p: keys.p, k: keys.k };
        }
    }
    catch(ex) {}
    return null;
}

async function saveKeys (name, keys) {
    /* Import once before persisting so malformed/tampered JWK storage fails
       closed instead of producing an apparently valid but unusable login. */
    await importPrivateKey(keys.k);
    localStorage.setItem("mechat.keys." + name, JSON.stringify({ p: keys.p, k: keys.k }));
}

function setName (name) {
    let authGeneration = (APP.authGeneration || 0) + 1;
    APP.authGeneration = authGeneration;
    name = String(name || "").trim();
    if(!name.length) {
        showOnboarding("Please enter a username.");
        if(DOM.nameInput) DOM.nameInput.focus();
        return;
    }
    /* A new/reconnected socket is anonymous until the name ack arrives.
       Mark it unauthenticated up front so queued file traffic cannot be
       flushed on connect before the name is registered. */
    APP.named = false;
    APP.ready = false;
    if(DOM.nameSubmit) DOM.nameSubmit.disabled = true;
    APP.socket.emit("set name", name, async function (result) {
        if(DOM.nameSubmit) DOM.nameSubmit.disabled = false;
        processMessage(result.message);
        if(result.success) {
            try {
                APP.named = true;
                APP.keys = loadKeys(name) || await generateKeys();
                if(!await validIdentityKeys(APP.keys)) APP.keys = await generateKeys();
                await saveKeys(name, APP.keys);
                if(authGeneration !== APP.authGeneration) return;
                APP.pubKey = APP.keys.p;
                APP.name = name;
                setCookie("name", name, 1);
                await computeSecrets();
                if(authGeneration !== APP.authGeneration) return;
                APP.socket.emit("set pubkey", APP.pubKey, function (result) {
                    if(authGeneration !== APP.authGeneration) return;
                    processMessage(result.message);
                    if(result.success) {
                        APP.ready = true;
                        enterApp();
                        if(typeof joinDefaultRoom === "function") {
                            joinDefaultRoom().catch(function (ex) {
                                processMessage({ type: 4, message: "error: " + (ex && ex.message ? ex.message : ex) });
                            });
                        }
                        if(typeof filesOnReady === "function") filesOnReady();
                    }
                    else if(!isAuthed()) {
                        showOnboarding((result.message && result.message.message) || "Could not register encryption key.");
                    }
                });
            }
            catch(ex) {
                if(authGeneration !== APP.authGeneration) return;
                APP.named = false;
                showOnboarding("Could not initialize P-384 identity: " + (ex && ex.message ? ex.message : ex));
            }
        }
        else if(!isAuthed()) {
            APP.name = "";
            setCookie("name", "", -1);
            showOnboarding((result.message && result.message.message) || "Could not set username.");
            if(DOM.nameInput) DOM.nameInput.value = name;
        }
    });
}

function joinRoom (roomInput, pass, onResult, auto) {
    if(typeof roomInput !== "string" || !roomInput.length) {
        let text = "error: invalid command or missing parameter";
        processMessage({ type: 4, message: text });
        if(onResult) onResult(false, text);
        return;
    }
    let room = roomInput.substring(0, 1) !== "#" ? "#" + roomInput : roomInput;
    if(room.length > APP.maxRoomLength) {
        let text = "error: room name can not be longer than " + (APP.maxRoomLength - 1) + " characters";
        processMessage({ type: 4, message: text });
        if(onResult) onResult(false, text);
        return;
    }
    APP.socket.emit("room info", room, async function (info) {
        let salt = (info && info.salt) || (pass === "" ? OPENROOMSALT : randomHexSalt()),
            prevKey = APP.roomKeys[room],
            prevVerifier = APP.roomVerifiers[room],
            derived;
        try {
            derived = (auto && pass === "" && salt === OPENROOMSALT && prevKey !== undefined)
                ? { encKey: prevKey, verifier: prevVerifier }
                : await deriveRoomKeys(pass, salt);
        }
        catch(ex) {
            let text = "error: " + (ex && ex.message ? ex.message : ex);
            processMessage({ type: 4, message: text });
            if(onResult) onResult(false, text);
            return;
        }
        APP.roomKeys[room] = derived.encKey;
        APP.roomVerifiers[room] = derived.verifier;
        APP.socket.emit("join room", room, APP.roomVerifiers[room], salt, function (result) {
            if(result.success) {
                if(!auto) setView("chat");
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
            if(onResult) onResult(!!result.success, result.message && result.message.message);
        });
    });
}

async function joinDefaultRoom () {
    /* reconnect keeps its cached key/tab; the server already re-joined
       the socket to #general during the name handshake */
    if(document.getElementById("#general_tab") && APP.roomKeys["#general"] !== undefined) return;
    /* select immediately so login lands directly in #general and notices
       emitted before the join ack are not wiped by a later tab switch */
    if(APP.roomKeys["#general"] === undefined) {
        let derived = await deriveRoomKeys("", OPENROOMSALT);
        APP.roomKeys["#general"] = derived.encKey;
        APP.roomVerifiers["#general"] = derived.verifier;
    }
    createTab("#general", 2, true);
    setView("chat");
    joinRoom("#general", "", null, true);
}

function submitRoomForm (e) {
    if(e) e.preventDefault();
    let name = DOM.roomNameInput ? DOM.roomNameInput.value.trim() : "",
        pass = DOM.roomPasswordInput ? DOM.roomPasswordInput.value : "";
    if(!name) {
        if(DOM.roomFormError) DOM.roomFormError.textContent = "Enter a channel name first.";
        if(DOM.roomNameInput) DOM.roomNameInput.focus();
        return;
    }
    if(/\s/.test(name)) {
        if(DOM.roomFormError) DOM.roomFormError.textContent = "Channel names cannot contain spaces.";
        return;
    }
    if(DOM.roomFormError) DOM.roomFormError.textContent = "";
    joinRoom(name, pass, function (success, message) {
        if(success) {
            if(DOM.roomNameInput) DOM.roomNameInput.value = "";
            if(DOM.roomPasswordInput) DOM.roomPasswordInput.value = "";
            if(DOM.roomFormError) DOM.roomFormError.textContent = "";
        }
        else if(DOM.roomFormError) {
            DOM.roomFormError.textContent = (message || "Could not join channel.").replace(/^\*+\s*|\s*\*+$/g, "");
        }
    });
}

async function processCommand (message) {
    let parsed = message.split(/[ ]+/).filter(Boolean);
    let command = parsed[0];
    let room = "", recipient = "", action = "";

    
    if((command === "/join" || command === "/leave" || command === "/msg") && !parsed[1]) {
        processMessage({ type: 4, message: "error: invalid command or missing parameter" });
        return;
    }
    
    switch (command) {
        case "/join":
            joinRoom(parsed[1], parsed[2] || "", null);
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

            
            let afterCommand = message.slice(parsed[0].length);
            message = afterCommand.slice(afterCommand.indexOf(recipient) + recipient.length).trim();

            
            if(strToUTF8Arr(message).length > APP.maxMessageBytes) {
                processMessage({ type: 4, message: "error: message can not be longer than " + APP.maxMessageBytes + " bytes" });
                break;
            }

            if(message.length) {
                if(getUser(recipient)) {
                    if(APP.blockedPeers && APP.blockedPeers[recipient]) {
                        processMessage({ type: 4, message: "error: fingerprint changed for [" + recipient + "] — verify out of band before messaging" });
                        break;
                    }
                    let peer = APP.users.find(u => u.name === recipient),
                        cachedPins;
                    try { cachedPins = JSON.parse(localStorage.getItem("mechat.fp")) || {}; }
                    catch(ex) { cachedPins = {}; }
                    if(!peer || cachedPins[recipient] !== byteArrToHex(peer.pubKey)) {
                        processMessage({ type: 4, message: "error: public key for [" + recipient + "] changed — verify out of band before messaging" });
                        break;
                    }
                    if(!validSecret(APP.secrets[recipient])) {
                        processMessage({ type: 4, message: "error: P-384 key for [" + recipient + "] is not ready yet" });
                        break;
                    }
                    setView("chat");
                    createTab(recipient, 1, true);
                    let messageId = await getMessageId(),
                        ts = getFormattedUTCTimestamp();
                    let m = {
                        type: 1,
                        message: await encryptMessage(message, messageId, APP.secrets[recipient], recipient, 1, { sender: APP.name, ts: ts }),
                        messageid: messageId,
                        recipient: recipient,
                        ts: ts
                    };
                    sendTo(m);
                }
                else if(getRoom(recipient)) {
                    setView("chat");
                    createTab(recipient, 2, true);
                    let messageId = await getMessageId(),
                        ts = getFormattedUTCTimestamp();
                    let m = {
                        type: 2,
                        message: await encryptMessage(message, messageId, APP.roomKeys[recipient], recipient, 2, { sender: APP.name, ts: ts }),
                        messageid: messageId,
                        recipient: recipient,
                        ts: ts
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
                
                let messageId = await getMessageId(),
                    ts = getFormattedUTCTimestamp();
                /* open rooms legitimately use a key with an empty password,
                   so check for undefined rather than truthiness */
                let secret = APP.roomKeys[recipient] !== undefined ? APP.roomKeys[recipient] : APP.secrets[recipient];
                if(secret === undefined || (APP.roomKeys[recipient] === undefined && APP.blockedPeers && APP.blockedPeers[recipient])) {
                    processMessage({ type: 4, message: "error: fingerprint changed or no shared key for [" + recipient + "] — verify out of band" });
                    break;
                }
                let m = {
                    type: 3,
                    message: await encryptMessage(action, messageId, secret, recipient, 3, { sender: APP.name, ts: ts }),
                    messageid: messageId,
                    recipient: recipient,
                    ts: ts
                };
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

function markMessageSeen (tab, id) {
    if(!id) return true;
    if(!Object.hasOwn(APP.seenMessageIds, tab)) APP.seenMessageIds[tab] = Object.create(null);
    let seen = APP.seenMessageIds[tab];
    if(Object.prototype.hasOwnProperty.call(seen, id)) return false;
    seen[id] = true;
    let keys = Object.keys(seen);
    if(keys.length > 2000) delete seen[keys[0]];
    return true;
}

async function waitForPeerSecret (name) {
    for(let attempt = 0; attempt < 200; attempt++) {
        if(validSecret(APP.secrets[name])) return APP.secrets[name];
        if(APP.blockedPeers && APP.blockedPeers[name]) throw new Error("Peer identity requires verification.");
        await new Promise(resolve => setTimeout(resolve, 25));
    }
    throw new Error("Peer encryption key is not ready.");
}

async function processMessage (message) {
    message.sender = message.sender || "server";
    message.recipient = message.recipient || "server";
    let tab = message.recipient.substring(0, 1) === "#" ? message.recipient : APP.name === message.sender ? message.recipient : message.sender,
        isRoom = message.recipient.substring(0, 1) === "#";

    /* A peer whose identity key changed is blocked until the user explicitly
       re-verifies it: drop direct traffic from/to that peer rather than
       silently trusting the new key. */
    if(!isRoom && (message.type === 1 || message.type === 3) &&
       APP.blockedPeers && APP.blockedPeers[tab]) {
        if(APP.roomKeys[message.recipient] === undefined) return;
    }

    if((message.type === 1 || message.type === 2 || message.type === 3) &&
       message.messageid && APP.seenMessageIds[tab] &&
       Object.prototype.hasOwnProperty.call(APP.seenMessageIds[tab], message.messageid)) {
        return; /* replayed or duplicate message id */
    }

    let ctx = { sender: message.sender, ts: message.ts };
    if(message.type === 1) {
        try {
            let secret = APP.secrets[tab];
            if(!validSecret(secret)) secret = await waitForPeerSecret(tab);
            message.message = await decryptMessage(message.message, message.messageid, secret, message.recipient, message.type, ctx);
        }
        catch(ex) {
            
            await processMessage({ type: 4, message: ex });
            return;
        }       
    }

    if(message.type === 2) {
        try {
            message.message = await decryptMessage(message.message, message.messageid, APP.roomKeys[message.recipient], message.recipient, message.type, ctx);
        }
        catch(ex) {
            await processMessage({ type: 4, message: ex });
            return;
        }       
    }

    if(message.type === 3) {
        try {
            let secret = APP.roomKeys[message.recipient] !== undefined ? APP.roomKeys[message.recipient] : APP.secrets[tab];
            if(APP.roomKeys[message.recipient] === undefined && !validSecret(secret)) secret = await waitForPeerSecret(tab);
            message.message = await decryptMessage(message.message, message.messageid, secret, message.recipient, message.type, ctx);
        }
        catch(ex) {
            await processMessage({ type: 4, message: ex });
            return;
        }       
    }

    if((message.type === 1 || message.type === 2 || message.type === 3) &&
       !markMessageSeen(tab, message.messageid)) return;

    let msg = createMessage(message);
    createTab(tab, message.type, false);
    
    /* server notices are shown live in the current pane (type > 3), so
       never blink the server tab (or the page title) for them */
    if(tab !== "server") {
        if(APP.activeTab !== tab) APP.blinkTab[tab] = true;
        if(message.sender !== APP.name) APP.blink = true;
    }

    if(message.recipient === APP.name) {
        APP.socket.emit("receipt", { messageid: message.messageid, sender: message.sender, recipient: message.recipient });
    }

    
    APP.messages[tab] = APP.messages[tab] || [];
    APP.messages[tab].push({ id: message.messageid || null, html: msg.outerHTML });
    if(APP.messages[tab].length > APP.maxMessageHistory) APP.messages[tab].shift();
        
    if(APP.activeTab === tab || message.type > 3) {
        displayMessage(msg);    
    }
}

async function processMessages (messages) {
    for(let message of messages) await processMessage(message);
}

function processReceipt (receipt) {
    
    let list = APP.messages[receipt.recipient], entry;
    if(list) {
        for(let i = 0; i < list.length; i++) {
            if(list[i].id === receipt.messageid) {
                entry = list[i];
                break;
            }
        }
        if(entry) {
            let holder = document.createElement("span");
            holder.innerHTML = entry.html;
            let mark = holder.querySelector('.receipt[id="' + receipt.messageid + '"]');
            if(mark) {
                mark.textContent = "✓";
                entry.html = holder.innerHTML;
            }
        }
    }
    let r = document.getElementById(receipt.messageid);
    if(r) {
        //set checkmark
        r.textContent = "\u2713";
    }
}

function connect () {
    DOM.chatServer.textContent = location.hostname;
    DOM.connIndicator.className = "connected";
}

function disconnect () {
    DOM.chatServer.textContent = "disconnected";
    DOM.connIndicator.className = "disconnected";
    APP.named = false;
    APP.ready = false;
    if(typeof filesOnDisconnect === "function") filesOnDisconnect();
}

function initSocket (data) {
    if(APP.instance && APP.instance !== data.instance) {
        APP.socket.disconnect();
        location.reload();
        return;
    }
    APP.version = data.version;
    APP.instance = data.instance;

    /* every connection is a fresh server socket: pause file traffic until
       the name + pubkey handshake completes so nothing gets emitted (or
       buffered by socket.io) against an anonymous socket */
    APP.named = false;
    APP.ready = false;
    if(typeof filesOnDisconnect === "function") filesOnDisconnect();
    if(APP.name) setName(APP.name);
}

function init () {
    window.onclick = function () { APP.blink = false; };
    window.onkeydown = function () { APP.blink = false; };
    window.onmouseover = function () { APP.blink = false; };

    initMobileViewport();
    createServerTab();
}

const APP = {
    version: 0,
    instance: 0,
    name: getCookie("name") || "",
    named: false,
    ready: false,
    authGeneration: 0,
    socket: io(location.protocol + "//" + location.hostname + ":" + location.port),
    users: [],
    rooms: [],
    maxNameLength: 20,
    maxRoomLength: 21,
    maxMessageLength: 16384,
    maxMessageBytes: 16384,
    maxMessageHistory: 500, 
    activeTab: "",
    blink: false,
    blinkTab: Object.create(null),
    messages: Object.create(null),
    seenMessageIds: Object.create(null),
    blockedPeers: Object.create(null),
    roomVerifiers: Object.create(null),
    roomKeys: Object.create(null),
    keys: {},
    secrets: Object.create(null)
};

const DOM = {
    myName: document.getElementById("myName"),
    logout: document.getElementById("logout"),
    nameInput: document.getElementById("nameInput"),
    nameSubmit: document.getElementById("nameSubmit"),
    onboardForm: document.getElementById("onboardForm"),
    onboardError: document.getElementById("onboardError"),
    onboardConnecting: document.getElementById("onboardConnecting"),
    onboardConnectingText: document.getElementById("onboardConnectingText"),
    fxBoot: document.getElementById("fxBoot"),
    chatServer: document.getElementById("chatServer"),
    connIndicator: document.getElementById("connIndicator"),
    tabs: document.getElementById("tabs"),
    chatInputArea: document.getElementById("chatInputArea"),
    chatInput: document.getElementById("chatInput"),
    chatSend: document.getElementById("chatSend"),
    messages: document.getElementById("messages"),
    userList: document.getElementById("userList"),
    roomList: document.getElementById("roomList"),
    roomForm: document.getElementById("roomForm"),
    roomNameInput: document.getElementById("roomNameInput"),
    roomPasswordInput: document.getElementById("roomPasswordInput"),
    roomFormError: document.getElementById("roomFormError"),
    mobileContactsBtn: document.getElementById("mobileContactsBtn"),
    mobileMessagesBtn: document.getElementById("mobileMessagesBtn"),
    fileInput: document.getElementById("fileInput")
};

APP.socket.on("connect", connect);
APP.socket.on("init", initSocket);
APP.socket.on("users", users => {
    Promise.resolve(updateUsers(users)).then(() => {
        if(typeof filesRenderAll === "function") filesRenderAll();
    }).catch(ex => {
        processMessage({ type: 4, message: "error updating P-384 peer keys: " + (ex && ex.message ? ex.message : ex) });
    });
});
APP.socket.on("rooms", updateRooms);
let messageQueue = Promise.resolve();
let commandQueue = Promise.resolve();
APP.socket.on("message", message => {
    messageQueue = messageQueue.then(() => processMessage(message)).catch(ex => {
        console.error("message processing failed:", ex);
    });
});
APP.socket.on("messages", messages => {
    messageQueue = messageQueue.then(() => processMessages(messages)).catch(ex => {
        console.error("history processing failed:", ex);
    });
});
APP.socket.on("receipt", receipt => {
    messageQueue = messageQueue.then(() => processReceipt(receipt));
});
APP.socket.on("disconnect", disconnect);

if(DOM.onboardForm) {
    DOM.onboardForm.onsubmit = function (e) {
        e.preventDefault();
        setName(DOM.nameInput.value);
    };
}

DOM.nameInput.onkeydown = function (e) {
    if(e.key === "Escape") {
        this.value = "";
    }
};

DOM.nameInput.onkeyup = function (e) {
    if(this.value.length > APP.maxNameLength) {
        this.value = this.value.slice(0, APP.maxNameLength);
    }
};

if(DOM.roomForm) {
    DOM.roomForm.onsubmit = submitRoomForm;
}
if(DOM.roomNameInput) {
    DOM.roomNameInput.addEventListener("input", function () {
        if(DOM.roomFormError) DOM.roomFormError.textContent = "";
    });
}

function sendChatInput () {
    if(!APP.name.length) {
        processMessage({ type: 4, message: "*** you need to choose a name first ***" });
        return;
    }
    let value = DOM.chatInput.value,
        command = value.substring(0, 1) === "/" ? value : "/msg " + APP.activeTab + " " + value;
    commandQueue = commandQueue.then(() => processCommand(command)).catch(ex =>
        processMessage({ type: 4, message: "error: " + (ex && ex.message ? ex.message : ex) }));
    DOM.chatInput.value = "";
}

DOM.chatInput.onkeydown = function (e) {
    if(e.key !== "Enter") {
        return;
    }
    e.preventDefault();
    sendChatInput();
};

if(DOM.chatSend) {
    DOM.chatSend.onclick = function () {
        sendChatInput();
        DOM.chatInput.focus();
    };
}

DOM.chatInput.onkeyup = function (e) {
    if(this.value.length > APP.maxMessageLength) {
        this.value = this.value.slice(0, APP.maxMessageLength);
    }
};

if(DOM.mobileContactsBtn) {
    DOM.mobileContactsBtn.onclick = function () { setView("list"); };
}
if(DOM.mobileMessagesBtn) {
    DOM.mobileMessagesBtn.onclick = function () {
        setView("chat");
        if(DOM.chatInput && DOM.chatInputArea && !DOM.chatInputArea.hidden) DOM.chatInput.focus();
    };
}

function initMobileViewport () {
    let vv = window.visualViewport,
        mobile = window.matchMedia("(max-width: 760px)"),
        lastHeight = vv ? vv.height : window.innerHeight;

    function update () {
        let h = vv ? vv.height : window.innerHeight,
            top = vv ? vv.offsetTop : 0;
        h = Math.max(1, Math.round(h));
        top = Math.max(0, Math.round(top));
        document.documentElement.style.setProperty("--app-height", h + "px");
        document.documentElement.style.setProperty("--app-offset", top + "px");

        if(mobile.matches && window.scrollY) {
            try { window.scrollTo(0, 0); } catch(ex) {}
        }
        if(mobile.matches && lastHeight - h > 80 && document.activeElement === DOM.chatInput && DOM.messages) {
            DOM.messages.scrollTop = DOM.messages.scrollHeight;
        }
        lastHeight = h;
    }

    function schedule () {
        update();
        setTimeout(update, 60);
        setTimeout(update, 250);
        setTimeout(update, 500);
    }

    if(vv) {
        vv.addEventListener("resize", update);
        vv.addEventListener("scroll", update);
    }
    window.addEventListener("resize", update);
    window.addEventListener("orientationchange", function () { setTimeout(update, 120); });
    document.addEventListener("focusin", schedule);
    document.addEventListener("focusout", schedule);
    update();
}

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
        
        setTimeout(function () { document.title = "mechat.io"; }, 500);
    }
    Object.keys(APP.blinkTab).forEach(function (name) {
        if(name === "server") { APP.blinkTab[name] = false; return; }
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

