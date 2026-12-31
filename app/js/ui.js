function wireTab (t, name) {
    t.setAttribute("role", "tab");
    t.tabIndex = 0;
    t.onclick = function (e) {
        if(e.target && e.target.closest && e.target.closest(".tabX")) return;
        selectTab(name);
    };
    t.onkeydown = function (e) {
        if(e.target && e.target.closest && e.target.closest(".tabX")) return;
        if(e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            selectTab(name);
        }
    };
}

function createServerTab () {
    let t = document.createElement("span"),
        n = document.createElement("span"),
        name = "server";

    t.id = name + "_tab";
    t.dataset.type = 0;
    t.className = "tabRoom active";

    n.textContent = name;
    n.className = "activeTab";
    n.id = "serverTab";

    t.appendChild(n);
    wireTab(t, name);
    DOM.tabs.appendChild(t);
    selectTab(name);
}

function createTab (name, type, select) {
    if(APP.name === name) return;
    if(document.getElementById(name + "_tab")) {
        if(select && APP.activeTab !== name) selectTab(name);
        return;
    }
    
    let t = document.createElement("span"),
        n = document.createElement("span"),
        x = document.createElement("span");

    t.id = name + "_tab";
    t.dataset.type = type;
    t.className = (type === 2) ? "tabRoom" : "tabName";

    n.textContent = name;
    n.className = "inactiveTab";

    x.innerHTML = "&#x2715;";
    x.className = "tabX";
    x.title = "close " + name;
    x.setAttribute("role", "button");
    x.setAttribute("aria-label", "Close " + name);
    x.tabIndex = 0;
    x.onclick = function (e) {
        e.stopPropagation();
        closeTab(name, true);
    };
    x.onkeydown = function (e) {
        if(e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            e.stopPropagation();
            closeTab(name, true);
        }
    };

    t.appendChild(n);
    t.appendChild(x);
    wireTab(t, name);

    DOM.tabs.appendChild(t);
    if(select) selectTab(name);
}

function selectTab (name) {
    let t = document.getElementById(name + "_tab");

    if(t) {
        APP.activeTab = name;
        for(let i = 0; i < t.parentNode.children.length; i++) {
            let tab = t.parentNode.children[i],
                active = tab === t;
            tab.classList.toggle("active", active);
            tab.setAttribute("aria-selected", active ? "true" : "false");
            if(tab.firstElementChild) tab.firstElementChild.className = active ? "activeTab" : "inactiveTab";
        }

        DOM.messages.innerHTML = (APP.messages[name] || []).map(function (m) { return m.html; }).join("");
        DOM.messages.scrollTop = DOM.messages.scrollHeight;
    }
    APP.blinkTab[name] = false;
    DOM.chatInput.focus();
}

function closeTab (name, leave) {
    let t = document.getElementById(name + "_tab");
    if(t) {
        let wasActive = APP.activeTab === name;
        // leave room
        if(leave && parseInt(t.dataset.type, 10) === 2) {
            processCommand("/leave " + name);
        }

        if(t.parentNode) {
            if(wasActive) {
                let prev = t.previousElementSibling;
                let next = prev || t.nextElementSibling;
                if(next && next.firstElementChild) selectTab(next.firstElementChild.textContent);
            }
            t.parentNode.removeChild(t);
        }
    }
}

async function updateUsers (users) {
    let eventUsers = users.slice().sort(function (a, b) {
            let ra = a.name,
                rb = b.name;
            if(ra < rb) return -1;
            if(ra > rb) return 1;
            return 0;
        });
    DOM.userList.innerHTML = "";

    
    APP.blockedPeers = APP.blockedPeers || Object.create(null);
    APP.warnedFp = APP.warnedFp || Object.create(null);
    let updateGeneration = (APP.userUpdateGeneration || 0) + 1;
    APP.userUpdateGeneration = updateGeneration;
    APP.users = eventUsers;
    let previousBlocked = Object.assign(Object.create(null), APP.blockedPeers),
        previousSecrets = Object.assign(Object.create(null), APP.secrets);
    let fpCache, previousCache = localStorage.getItem("mechat.fp");
    try {
        let parsed = JSON.parse(previousCache) || {};
        if(typeof parsed !== "object" || Array.isArray(parsed)) parsed = {};
        fpCache = Object.assign(Object.create(null), parsed);
    }
    catch(ex) { fpCache = Object.create(null); }

    let rows = [];
    for(let i = 0; i < eventUsers.length; i++) {
        let name = eventUsers[i].name;
        let pubKey = eventUsers[i].pubKey;
        let fp = await fingerprint(pubKey);
        let keyHex = byteArrToHex(pubKey);
        let isSelf = name === APP.name;
        let hasPin = Object.hasOwn(fpCache, name) && fpCache[name] != null;
        let pinnedKey = hasPin ? fpCache[name] : null;
        let fullPin = typeof pinnedKey === "string" && /^[0-9a-f]{194}$/.test(pinnedKey);
        let oldFp = fullPin ? await fingerprint(hexToByteArr(pinnedKey)) : "invalid cached pin";

        if(!isSelf && hasPin && (!fullPin || pinnedKey !== keyHex)) {
            if(updateGeneration === APP.userUpdateGeneration) APP.blockedPeers[name] = true;
            let warnKey = name + ":" + keyHex;
            if(!APP.warnedFp[warnKey]) {
                APP.warnedFp[warnKey] = true;
                processMessage({ type: 6, message: "*** identity changed for [" + name + "] — was " + oldFp + ", now " + fp + "; messaging halted until re-verified out of band ***" });
            }
        }
        else {
            if(updateGeneration === APP.userUpdateGeneration) delete APP.blockedPeers[name];
            if(!isSelf) fpCache[name] = keyHex;
        }

        let user = document.createElement("span");
        user.dataset.name = name;
        user.className = "userRow" + (isSelf ? " myUser" : "") + (APP.blockedPeers[name] ? " blockedUser" : "");
        user.title = "Public key: " + byteArrToHex(pubKey) + "\nFingerprint: " + fp +
            (APP.blockedPeers[name] ? "\nFingerprint changed — verify out of band before messaging" : "");

        let userName = document.createElement("span");
        userName.className = "userName";
        userName.textContent = name;
        user.appendChild(userName);

        let fps = document.createElement("span");
        fps.className = "fingerprint";
        fps.textContent = fp;
        user.appendChild(fps);

        if(!isSelf) {
            user.tabIndex = 0;
            user.setAttribute("role", "button");
            user.setAttribute("aria-label", "Message " + name);

            if(APP.blockedPeers[name]) {
                let trust = document.createElement("span");
                trust.className = "trustAction";
                trust.textContent = "Trust " + fp;
                trust.title = "Accept new fingerprint " + fp + " for " + name;
                trust.onclick = function (e) {
                    e.stopPropagation();
                    trustPeerFingerprint(name);
                };
                user.appendChild(trust);
            }
            user.onclick = function () { setView("chat"); createTab(user.dataset.name, 1, true); };
            user.onkeydown = function (e) {
                if(e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    setView("chat");
                    createTab(user.dataset.name, 1, true);
                }
            };

            let chat = document.createElement("span");
            chat.className = "chatAction";
            chat.textContent = "Chat";
            chat.title = "Start a direct message with " + name;
            chat.onclick = function (e) {
                e.stopPropagation();
                setView("chat");
                createTab(user.dataset.name, 1, true);
            };
            user.appendChild(chat);

            let send = document.createElement("span");
            send.className = "fileSend";
            send.textContent = "⬆ File";
            send.title = "send a file to " + name;
            send.onclick = function (e) {
                e.stopPropagation();
                filesPick(user.dataset.name);
            };
            user.appendChild(send);
        }

        let listitem = document.createElement("div");
        listitem.classList.add("registryRow");
        listitem.appendChild(user);
        rows.push(listitem);
    }

    try {
        await computeSecrets(updateGeneration, eventUsers);
        if(updateGeneration === APP.userUpdateGeneration) {
            DOM.userList.replaceChildren(...rows);
            localStorage.setItem("mechat.fp", JSON.stringify(fpCache));
        }
    }
    catch(ex) {
        /* Restore both in-memory and persisted trust state on import failure. */
        if(updateGeneration === APP.userUpdateGeneration) {
            APP.blockedPeers = previousBlocked;
            APP.secrets = previousSecrets;
            if(previousCache === null) localStorage.removeItem("mechat.fp");
            else localStorage.setItem("mechat.fp", previousCache);
        }
        throw ex;
    }
}

/* shared secrets are derived on demand: any users-list update recomputes
   them, so a client that connects with keys already in hand (cookie name)
   still gets secrets for everyone already online */
async function computeSecrets (generation, users) {
    if(!APP.keys || !APP.keys.k) return;
    let privateKey = await importPrivateKey(APP.keys.k);
    users = users || APP.users.slice();
    let currentNames = Object.create(null);
    await Promise.all(users.map(async user => {
        let name = user.name;
        currentNames[name] = true;
        if(name === APP.name) return;
        if(APP.blockedPeers && APP.blockedPeers[name]) {
            delete APP.secrets[name];
            return;
        }
        try {
            let secret = await getSharedSecret(privateKey, user.pubKey);
            /* A slow earlier update must not overwrite a newer identity key. */
            if(generation === undefined || generation === APP.userUpdateGeneration) APP.secrets[name] = secret;
        }
        catch(ex) {
            if(generation === undefined || generation === APP.userUpdateGeneration) delete APP.secrets[name];
        }
    }));
    if(generation === undefined || generation === APP.userUpdateGeneration) {
        for(let name of Object.keys(APP.secrets)) if(!currentNames[name]) delete APP.secrets[name];
    }
}

/* Explicit out-of-band verification action: pins the peer's current key and
   re-enables direct messaging/file transfers. */
async function trustPeerFingerprint (name) {
    if(typeof name !== "string") return false;
    let peer = null;
    for(let i = 0; i < APP.users.length; i++) {
        if(APP.users[i].name === name) { peer = APP.users[i]; break; }
    }
    if(!peer) return false;
    let fp = await fingerprint(peer.pubKey),
        keyHex = byteArrToHex(peer.pubKey),
        fpCache;
    try {
        let parsed = JSON.parse(localStorage.getItem("mechat.fp")) || {};
        if(typeof parsed !== "object" || Array.isArray(parsed)) parsed = {};
        fpCache = Object.assign(Object.create(null), parsed);
    }
    catch(ex) { fpCache = Object.create(null); }
    fpCache[name] = keyHex;
    delete APP.blockedPeers[name];
    delete APP.warnedFp[name + ":" + keyHex];
    localStorage.setItem("mechat.fp", JSON.stringify(fpCache));
    await computeSecrets(APP.userUpdateGeneration);
    processMessage({ type: 7, message: "*** fingerprint for [" + name + "] accepted: " + fp + " ***" });
    await updateUsers(APP.users.slice());
    return true;
}

function updateRooms (rooms) {
    APP.rooms = rooms.filter(Boolean).sort(function (a, b) {
            let ra = a.room,
                rb = b.room;
            if(ra < rb) return -1;
            if(ra > rb) return 1;
            return 0;
        });
    DOM.roomList.innerHTML = "";
    for(let i = 0; i < APP.rooms.length; i++) {
        let info = APP.rooms[i],
            room = info.room;
        let r = document.createElement("span");
        r.className = "roomRow";
        r.dataset.room = room;
        r.tabIndex = 0;
        r.setAttribute("role", "button");
        r.title = info.hash
            ? "Password-protected channel — click to enter password"
            : "Public channel — anyone can join and read; not confidential from the server";

        let roomName = document.createElement("span");
        roomName.className = "roomName";
        roomName.textContent = room;
        r.appendChild(roomName);

        let badge = document.createElement("span");
        badge.className = "roomBadge";
        badge.textContent = info.hash ? "🔒 password" : "public";
        r.appendChild(badge);

        r.onclick = function () {
            if(info.hash) {
                setView("list");
                if(DOM.roomNameInput) DOM.roomNameInput.value = room.replace(/^#/, "");
                if(DOM.roomPasswordInput) { DOM.roomPasswordInput.value = ""; DOM.roomPasswordInput.focus(); }
                if(DOM.roomFormError) DOM.roomFormError.textContent = "Enter the password for " + room + " below.";
            }
            else {
                setView("chat");
                processCommand("/join " + r.dataset.room);
            }
        };
        r.onkeydown = function (e) {
            if(e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                r.click();
            }
        };

        let listitem = document.createElement("div");
        listitem.classList.add("registryRow");
        listitem.appendChild(r);
        DOM.roomList.appendChild(listitem);
    }
}


function setView (v) {
    if(v !== "list" && v !== "chat") v = "list";
    document.body.dataset.view = v;
    if(DOM.mobileContactsBtn) {
        DOM.mobileContactsBtn.classList.toggle("active", v === "list");
        DOM.mobileContactsBtn.setAttribute("aria-pressed", v === "list" ? "true" : "false");
    }
    if(DOM.mobileMessagesBtn) {
        DOM.mobileMessagesBtn.classList.toggle("active", v === "chat");
        DOM.mobileMessagesBtn.setAttribute("aria-pressed", v === "chat" ? "true" : "false");
    }
}

function isAuthed () {
    return document.body.classList.contains("authed");
}

function hideSplash () {
    if(DOM.fxBoot) DOM.fxBoot.classList.add("bootDone");
}

function showOnboarding (message) {
    if(isAuthed()) return;
    if(DOM.fxBoot) DOM.fxBoot.classList.remove("bootDone");

    if(APP.name && APP.name.length) {
        DOM.onboardForm.hidden = true;
        DOM.onboardConnecting.hidden = false;
        if(DOM.onboardConnectingText) DOM.onboardConnectingText.textContent = "Reconnecting as " + APP.name + "…";
        return;
    }

    DOM.onboardConnecting.hidden = true;
    DOM.onboardForm.hidden = false;
    DOM.onboardError.textContent = message || "";
    DOM.nameInput.hidden = false;
    setTimeout(function () { try { DOM.nameInput.focus(); } catch(ex) {} }, 30);
}

function enterApp () {
    document.body.classList.add("authed");
    hideSplash();
    DOM.chatInputArea.hidden = false;
    if(DOM.myName) {
        DOM.myName.textContent = APP.name;
        DOM.myName.hidden = false;
    }
    if(DOM.logout) DOM.logout.hidden = false;
    DOM.nameInput.hidden = true;
    DOM.onboardForm.hidden = true;
    DOM.onboardError.textContent = "";
    setView("list");
}

function createMessage (message) {
    message.ts = message.ts || getFormattedUTCTimestamp();
    message.time = message.ts.split(" ")[1];

    let s = document.createElement("span"),
        st = document.createElement("span"),
        sr = document.createElement("span"),
        ss = document.createElement("span"),
        b = document.createElement("br"),
        t = document.createElement("span"),
        ts = document.createTextNode(" " + message.time + " ");

    //set message class
    switch (message.type) {
        case 0: s.className = "server_msg"; 
                break;
        case 1: s.className = (APP.name === message.sender) ? "send_private_msg" : "recv_private_msg";
                break;
        case 2: s.className = (APP.name === message.sender) ? "send_room_msg" : "recv_room_msg";
                break;
        case 3: s.className = "status_msg";
                break;
        case 4: s.className = "error_msg";
                break;
        case 5: s.className = "success_msg";
                break;
        case 6: s.className = "attention_msg";
                break;
        case 7: s.className = "info_msg";
                break;
    }

    if(!message.sender) message.sender = "server";
    
    //timestamp
    st.className = "timestamp";
    st.appendChild(ts);
    st.title = message.ts;
    
    s.appendChild(st);
    
    //show sender
    if(message.type === 1 || message.type === 2) {
        ss.className = "sender";
        
        let bold = document.createElement("strong");
        bold.textContent = message.sender;
        ss.appendChild(bold);
        ss.appendChild(document.createTextNode(": "));
        s.appendChild(ss);
    }
    if(message.type === 3) {
        ss.textContent = message.sender + " ";
        s.appendChild(ss); 
    }

    
    t.textContent = message.message;

    s.appendChild(t);

    //delivery receipt: only for private messages we sent (rooms have no
    //per-recipient receipt); trailing so it never indents the message start
    if(message.messageid && message.type === 1 && APP.name === message.sender) {
        sr.className = "receipt";
        sr.id = message.messageid;
        sr.innerHTML = "&#10007;";
        s.appendChild(sr);
    }
    s.appendChild(b);

    return s;
}

