/* task 17 / C-4: shared by BOTH sides — the browser bundle concatenates
   this file (client.js + util.js + crypto.js + ui.js) and app/server.js
   requires it for the hex/timestamp helpers. Keep it dependency-free and
   browser-context-clean at load time (document/window only inside
   function bodies). */

/* pad number with leading 0 */
function pad (num, size) {
    let s = num + "";
    while (s.length < size) s = "0" + s;
    return s;
}

function getFormattedUTCTimestamp () {
    let months = { 1:"Jan", 2:"Feb", 3:"Mar", 4:"Apr", 5:"May", 6:"Jun", 7:"Jul", 8:"Aug", 9:"Sep", 10:"Oct", 11:"Nov", 12:"Dec" };
    let d = new Date();
    return pad(d.getUTCDate(), 2) + "-" + months[d.getUTCMonth() + 1] + "-" + d.getUTCFullYear() + " " + pad(d.getUTCHours(), 2) + ":" + pad(d.getUTCMinutes(), 2) + ":" + pad(d.getUTCSeconds(), 2) + " UTC";
}

function getCookie (cname) {
    let n = cname + "=";
    let ca = document.cookie.split(";");
    for(let i = 0; i < ca.length; i++) {
        let c = ca[i];
        while(c.charAt(0) === " ") c = c.substring(1);
        if(c.indexOf(n) === 0) return c.substring(n.length, c.length);
    }
    return "";
}

function setCookie (cname, cvalue, exdays) {
    let d = new Date();
    d.setTime(d.getTime() + (exdays * 24 * 60 * 60 * 1000));
    let expires = "expires=" + d.toUTCString();
    /* task 25 / A-8c: SameSite=Lax always; Secure once the page is https
       (plain-HTTP prod would drop a Secure cookie — N-6 gates it). JS must
       read the name cookie, so no HttpOnly. */
    let flags = "; " + expires + "; path=/; SameSite=Lax";
    if(typeof location !== "undefined" && location.protocol === "https:") flags += "; Secure";
    document.cookie = cname + "=" + cvalue + flags;
}

function byteArrToHex (byteArr) {
    let hex = "", h = "", x = "", len = byteArr.length;
    for(let i = 0; i < len; i++) {
        x = byteArr[i];
        h = x.toString(16);
        if (x < 16) h = "0" + h;
        hex += h;
    }
    return hex;
}

/* task 16 / V-13: reject non-hex / odd-length input — NaN bytes are silent
   corruption. `*` not `+`: the client's padXor seeds the pad with "". */
function hexToByteArr (hex) {
    if(typeof hex !== "string" || !/^[0-9a-f]*$/.test(hex) || hex.length % 2 !== 0) {
        throw new Error("Invalid hex string");
    }
    let arr = [];
    for(let i = 0; i < hex.length; i += 2) {
        arr.push(parseInt(hex.slice(i, i + 2), 16));
    }
    return arr;
}

/* task 17 / C-2: TextEncoder/TextDecoder replace the deprecated
   escape/unescape pair */
function strToUTF8Arr (string) {
    return Array.from(new TextEncoder().encode(string));
}

function byteArrToUTF8Str (byteArr) {
    return new TextDecoder().decode(new Uint8Array(byteArr));
}

/* task 17 / C-4: the server half of the shared module (the bundle has no
   module — same guard shape the vendored curve25519.js uses) */
if(typeof module !== "undefined" && typeof module.exports !== "undefined") {
    module.exports = {
        pad: pad,
        getFormattedUTCTimestamp: getFormattedUTCTimestamp,
        byteArrToHex: byteArrToHex,
        hexToByteArr: hexToByteArr
    };
}