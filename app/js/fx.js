/* ============================================================
   fx.js — cyberpunk interface layer
   Pure decoration: boot sequence, matrix rain, decrypt
   scramble, synth blips, clock. Hooks the existing functions
   by rebinding (displayMessage, processMessage, processMessages,
   selectTab, sendTo) so client.js/ui.js stay untouched — the
   cache/render paths store FINAL text; only the live pane
   animates. Everything degrades silently if a node is missing.
   ============================================================ */

/* --- matrix rain ---------------------------------------------- */
(function fxRain () {
    var cv = document.getElementById("fxRain");
    if(!cv || !cv.getContext) return;
    var ctx = cv.getContext("2d");
    if(!ctx) return;

    var GLYPHS = "アイウエオカキクケコサシスセソタチツテトナニヌネノ0123456789ABCDEF<>+*#$%";
    var FONT = 14, cols = 0, drops = [], last = 0;

    function resize () {
        cv.width = window.innerWidth;
        cv.height = window.innerHeight;
        cols = Math.ceil(cv.width / FONT);
        drops = [];
        for(var i = 0; i < cols; i++) drops[i] = Math.random() * -60;
    }

    function frame (now) {
        requestAnimationFrame(frame);
        if(now - last < 50) return; /* ~20fps is plenty for background */
        last = now;
        if(document.hidden) return;

        ctx.fillStyle = "rgba(5, 5, 16, 0.22)";
        ctx.fillRect(0, 0, cv.width, cv.height);
        ctx.font = FONT + "px monospace";

        for(var i = 0; i < cols; i++) {
            var ch = GLYPHS.charAt((Math.random() * GLYPHS.length) | 0);
            var y = drops[i] * FONT;
            ctx.fillStyle = Math.random() < 0.06 ? "#ff2a6d" : (Math.random() < 0.5 ? "#00f0ff" : "#05ffa1");
            ctx.fillText(ch, i * FONT, y);
            if(y > cv.height && Math.random() > 0.975) drops[i] = 0;
            drops[i]++;
        }
    }

    window.addEventListener("resize", resize);
    resize();
    requestAnimationFrame(frame);
})();

/* --- decrypt scramble ------------------------------------------- */
var FX_GLYPHS = "!<>-_\\/[]{}=+*^?#01ABCDEF__";
var FX_QUIET = false; /* set while replaying stored history batches */

function fxScramble (node, text) {
    if(FX_QUIET) return;
    if(!node || !node.firstChild || typeof node.firstChild.nodeValue !== "string") return;
    if(!text.length) return;

    var dur = Math.min(750, 220 + text.length * 4);
    var start = performance.now();
    var target = text;

    function frame (now) {
        var p = Math.min(1, (now - start) / dur);
        var reveal = Math.floor(p * target.length);
        var out = target.slice(0, reveal);
        /* scramble window: a few glyphs past the reveal edge */
        var tail = Math.min(target.length - reveal, 20);
        for(var i = 0; i < tail; i++) {
            var c = target.charAt(reveal + i);
            out += (c === " " || c === "\n") ? c : FX_GLYPHS.charAt((Math.random() * FX_GLYPHS.length) | 0);
        }
        node.firstChild.nodeValue = p < 1 ? out : target;
        if(p < 1) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
}

/* find the body-text span inside a message row: the element whose next
   sibling is the trailing <br> (see createMessage in ui.js) */
function fxBodyNode (msg) {
    var kids = msg.children;
    for(var i = 0; i < kids.length; i++) {
        if(kids[i + 1] && kids[i + 1].tagName === "BR") return kids[i].firstChild;
    }
    return null;
}

/* --- synth blips -------------------------------------------------- */
var FX = { ctx: null, on: true, unlocked: false };

function fxUnlockAudio () {
    if(FX.unlocked) return;
    FX.unlocked = true;
    try {
        var AC = window.AudioContext || window.webkitAudioContext;
        if(AC) FX.ctx = new AC();
    }
    catch(ex) { FX.ctx = null; }
}

function fxBlip (freq, dur, gain, delay) {
    if(!FX.on || !FX.ctx) return;
    try {
        if(FX.ctx.state === "suspended") FX.ctx.resume();
        var t = FX.ctx.currentTime + (delay || 0);
        var osc = FX.ctx.createOscillator();
        var g = FX.ctx.createGain();
        osc.type = "square";
        osc.frequency.setValueAtTime(freq, t);
        g.gain.setValueAtTime(gain, t);
        g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
        osc.connect(g);
        g.connect(FX.ctx.destination);
        osc.start(t);
        osc.stop(t + dur + 0.02);
    }
    catch(ex) { /* silent */ }
}

var fxsndSend    = function () { fxBlip(1180, 0.06, 0.06); fxBlip(1560, 0.05, 0.05, 0.045); };
var fxsndRecv    = function () { fxBlip(520, 0.07, 0.07); fxBlip(780, 0.08, 0.06, 0.06); };
var fxsndRoom    = function () { fxBlip(660, 0.06, 0.055); };
var fxsndSystem  = function () { fxBlip(330, 0.09, 0.05); };
var fxsndKey     = function () { fxBlip(220, 0.025, 0.02); };
var fxsndSweep   = function () { fxBlip(180, 0.35, 0.05); fxBlip(360, 0.3, 0.045, 0.08); fxBlip(720, 0.25, 0.04, 0.16); };

window.addEventListener("keydown", fxUnlockAudio, { once: true });
window.addEventListener("pointerdown", fxUnlockAudio, { once: true });

var sndToggle = document.getElementById("sndToggle");
if(sndToggle) {
    sndToggle.onclick = function (e) {
        e.preventDefault();
        fxUnlockAudio();
        FX.on = !FX.on;
        sndToggle.textContent = FX.on ? "snd:on" : "snd:off";
        sndToggle.className = FX.on ? "" : "sndOff";
        if(FX.on) fxsndSystem();
    };
}

/* key ticks on the compose line */
if(DOM && DOM.chatInput) {
    DOM.chatInput.addEventListener("keydown", function () { fxsndKey(); });
}

/* --- clock --------------------------------------------------------- */
var clockEl = document.getElementById("clock");
if(clockEl) {
    function tickClock () {
        var d = new Date();
        function p (n) { return n < 10 ? "0" + n : "" + n; }
        clockEl.textContent = p(d.getUTCHours()) + ":" + p(d.getUTCMinutes()) + ":" + p(d.getUTCSeconds()) + " utc";
    }
    tickClock();
    setInterval(tickClock, 1000);
}

/* --- function hooks --------------------------------------------------- */

/* live pane: flash-in + decrypt the body text */
var fxLastText = null; /* plaintext of the message being processed — set
                          by the processMessage hook below; processMessage
                          decrypts IN PLACE, so it is read after the call */
var fxDisplayMessage = displayMessage;
displayMessage = function (msg) {
    fxDisplayMessage(msg);
    try {
        msg.classList.add("fxNew");
        fxScramble(fxBodyNode(msg), fxLastText);
    }
    catch(ex) {}
};

var fxProcessMessage = processMessage;
processMessage = function (message) {
    fxProcessMessage(message);
    try {
        fxLastText = typeof message.message === "string" ? message.message : null;
        /* sound: peers' chat gets a blip; system lines a soft one —
           quiet during history replays (FX_QUIET) so a 500-message room
           join doesn't machine-gun */
        if(!FX_QUIET) {
            if(message.sender !== APP.name && (message.type === 1 || message.type === 2 || message.type === 3)) {
                message.type === 2 ? fxsndRoom() : fxsndRecv();
            }
            else if(message.sender !== APP.name && (message.type === 5 || message.type === 6)) fxsndSystem();
        }
    }
    catch(ex) {}
};

/* history batches replay silently — no 500 stacked scrambles */
var fxProcessMessages = processMessages;
processMessages = function (messages) {
    FX_QUIET = true;
    try { fxProcessMessages(messages); }
    finally { FX_QUIET = false; }
};

/* the socket listeners were registered at client.js top level with the
   ORIGINAL function references — rebinding the globals alone leaves
   socket-delivered messages bypassing the wrappers (probe-found: receive
   blips never fired). Re-register the wrappers on the socket. */
APP.socket.off("message", fxProcessMessage);
APP.socket.on("message", processMessage);
APP.socket.off("messages", fxProcessMessages);
APP.socket.on("messages", processMessages);

/* tab switch: glitch the pane */
var fxSelectTab = selectTab;
selectTab = function (name) {
    fxSelectTab(name);
    try {
        var pane = DOM.messages;
        pane.classList.remove("fxGlitch");
        /* retrigger the animation */
        void pane.offsetWidth;
        pane.classList.add("fxGlitch");
    }
    catch(ex) {}
};

/* send: chirp */
var fxSendTo = sendTo;
sendTo = function (message) {
    fxSendTo(message);
    try { fxsndSend(); }
    catch(ex) {}
};

/* --- boot sequence ------------------------------------------------------ */
(function fxBoot () {
    var overlay = document.getElementById("fxBoot");
    var textEl = document.getElementById("fxBootText");
    if(!overlay || !textEl) return;

    var host = location.host || "localhost";
    var lines = [
        "MECHAT.IO v" + (typeof APP !== "undefined" && APP.version ? APP.version : "0.0.3") + " — SECURE UPLINK TERMINAL",
        "══════════════════════════════════════════════",
        "[ 0.001 ] mounting /dev/uplink0 .............. " + "OK",
        "[ 0.014 ] curve25519 crypto core ............. " + "OK",
        "[ 0.027 ] xor-block cipher + hmac-sha256 ..... " + "OK",
        "[ 0.041 ] TOFU fingerprint cache ............. " + "OK",
        "[ 0.058 ] uplink established: " + host,
        "",
        "> operator identification required"
    ];
    var full = lines.join("\n");
    var i = 0, done = false;

    function finish () {
        if(done) return;
        done = true;
        textEl.textContent = full;
        overlay.classList.add("bootDone");
        setTimeout(function () { if(overlay.parentNode) overlay.parentNode.removeChild(overlay); }, 700);
        fxsndSweep();
        if(DOM.nameInput) DOM.nameInput.focus();
    }

    function type () {
        if(done) return;
        if(i >= full.length) { setTimeout(finish, 350); return; }
        i += 1 + ((Math.random() * 2) | 0);
        textEl.textContent = full.slice(0, i);
        setTimeout(type, 6);
    }

    /* skip: any key or click lands on the terminal behind the overlay */
    window.addEventListener("keydown", function skip () {
        window.removeEventListener("keydown", skip);
        finish();
    });
    window.addEventListener("pointerdown", function skip2 () {
        window.removeEventListener("pointerdown", skip2);
        finish();
    });

    type();
})();