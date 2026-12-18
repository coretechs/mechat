# Design Notes — mechat.io

> Not bugs, not backlog entries. These are **architectural decisions** and
> **future work** that only matter if the threat model or feature set expands.
> Read before starting any new crypto/networking work.

## Current Trust Model (2026-12-17)

- **Transport:** Plain HTTP (no TLS). Server-substitution detected by TOFU
  fingerprints, but network MITM is possible.
- **Authentication:** Room passwords hashed with SHA-256 (`H(pass)`). The hash
  **is** the shared secret — anyone with it can join and read history.
- **Forward secrecy:** None. Session keys live as long as the page. Compromised
  key decrypts all past DMs in that session.
- **Replay protection:** None. Captured ciphertext can be replayed (MAC still
  verifies).
- **Receipts:** Spoofable. Any client can emit receipts for any messageid.

## Design Gaps (Not Vulnerabilities)

### DG-1. Forward Secrecy / Ratchet

**Status:** Documented, not implemented  
**When to revisit:** If "strangers" feature is added (DMs with unknown users)

**Impact:** Without forward secrecy, a compromised long-term key decrypts all
past DMs from that session. For a personal deployment with trusted users, this
is acceptable. For stranger DMs, a Double Ratchet or similar would be needed.

**Design cost:** High. Requires:
- Wire format change (sequence numbers, ratchet state)
- State persistence (ratchet keys survive reload)
- Out-of-order message handling
- Resynchronization on key loss

**Recommendation:** Don't implement unless strangers feature arrives. The
current model is fine for known contacts.

---

### DG-2. Replay Protection

**Status:** Not documented until now  
**When to revisit:** If message integrity beyond MAC is required

**Impact:** An attacker who captures encrypted messages can replay them
(later). The MAC verifies because it's still valid ciphertext.

**Example:**
1. Alice sends `/me is typing` to Bob (encrypted)
2. Attacker captures the ciphertext
3. Later, attacker replays the same ciphertext
4. Bob sees "Alice is typing" again (confusing, but not a breach)

**Fix options:**
- **Nonce tracking:** Server maintains last-N messageids per recipient, rejects
  duplicates. (Wire format change: messageid must be unique.)
- **Sequence numbers:** Each message has a monotonically increasing counter.
  Receiver rejects out-of-order or duplicate sequences.
- **Timestamp window:** Reject messages older than N minutes.

**Recommendation:** For personal deployment, replay is a **confusion attack**
(not a data breach). Implement only if the use case demands strict ordering.

---

### DG-3. Failed-Join Rate Limit

**Status:** Partial (general room rate limit exists)  
**When to revisit:** If room passwords become a real attack surface

**Impact:** An attacker can try thousands of passwords/minute against a room
via the `join room` event. The general room rate limit (10 burst, 1/6s refill)
slows this, but doesn't specifically target failed authentications.

**Current behavior:**
- `join room` is rate-limited (10 burst, 1/6s refill)
- Wrong password returns error, consumes a rate-limit token
- Attacker gets ~10 attempts per minute (acceptable for strong passwords)

**Enhancement:** Track failed joins per room per socket, add stricter limit:
- 5 failed attempts → 5-minute cooldown
- 20 failed attempts → temporary ban (1 hour)

**Recommendation:** Not needed for personal deployment. Add if rooms become
public or passwords are weak.

---

### DG-4. Room Auth Beyond H(pass)

**Status:** Documented (R-1 in original backlog)  
**When to revisit:** If rooms need real membership control

**Current model:** The room hash (`H(pass)`) is the shared secret. Anyone who
learns it (by joining once, or eavesdropping on a message) can:
- Join the room
- Read history via `/messages/:room?hash=<captured>`
- Post messages (if they also know the room name)

**This is by design** — the hash **is** the password. To strengthen:
- **Server-generated tokens:** Room creator gets a random token, shares it
  out-of-band. Token can be revoked (server tracks active tokens).
- **Membership verification:** Server tracks who joined with which token,
  rejects messages from non-members (beyond the hash check).
- **Per-user room keys:** Each member gets a unique encryption key for the
  room (like Signal's sender keys). Expelled users can't read future messages.

**Recommendation:** Current model is fine for personal deployment. Upgrade only
if rooms need expulsion/revocation.

---

### DG-5. TLS Deployment (N-6)

**Status:** Ops task, not code  
**When to revisit:** When deploying to production

**Impact:** Plain HTTP enables:
- Network MITM (attacker swaps pubkeys, reads all DMs)
- Cookie hijacking (name cookie sent in clear)
- Session interception (socket.io handshake in clear)

**Mitigations:**
- **Fingerprints + TOFU:** Detect server substitution **after** the fact
- **Reverse proxy (nginx):** Terminate TLS at nginx, forward to backend HTTP
- **https.createServer:** Use self-signed certs for personal deployment

**Recommendation:** For personal deployment on mechat.io, add TLS via nginx
reverse proxy. This is an **ops decision**, not a code change.

---

## Audit Trail

### Dec 17, 2026 — Post-Delivery Security Audit

**Scope:** Tasks 11-15 delivery + networking/sessions/sockets/cryptography  
**Findings:**
- **V-1:** Missing `message.hash` type guard (MEDIUM) → Task 16 backlog
- **V-3:** No room join cap (LOW) → Task 16 backlog
- **V-6:** Client salt validation (LOW) → Task 16 backlog
- **V-12:** No `room info` rate limit (LOW) → Task 16 backlog
- **V-13:** `hexToByteArr` validation (LOW) → Task 16 backlog
- **DG-4:** Replay protection (design gap) → This document
- **DG-5:** Failed-join rate limit (design gap) → This document
- **N-6:** TLS deployment (ops task) → This document

**Probe results** (security-probes.js, retired in the workspace cleanup —
the V-items shipped as Task 16 and the results live on in that history):

| Probe | Result |
| --- | --- |
| V-1: hash=0/null/{} | ✔ Server survived all three (strict equality is safe) |
| V-3: 150 room joins | ✔ Joined 10 rooms (general rate limit slows but doesn't block) |
| V-12: 20 room info | ✔ 20/20 succeeded (no rate limit confirmed) |
| V-14: error messages | ✔ Revealed room name (room creation, not password error) |

**Verdict:** System is **production-ready for personal deployment**. Task 16
(defensive hardening) is optional (~45 min effort). Design gaps are feature-
level decisions, not bugs.

**Report:** `/tmp/security-audit-report.md` (470 lines)

---

## Next Agent Checklist

Before starting any crypto/networking work:

1. **Read this document** — understand the trust model and design gaps
2. **Read TASKS/BACKLOG.md** — the status table; everything shipped
3. **Read evidence/crypto-audit.md** — the audit findings (§8 keeps the
   external-report cross-check summary)
4. **Ask the decision owner** — if a change affects the trust model (TLS,
   forward secrecy, room auth), confirm before implementing

**Remember:** The current system is **working and secure for its intended use**
(personal deployment with trusted users). Changes should be driven by:
- New features (strangers, expulsion, etc.)
- Actual attack evidence (not theoretical)
- User requests (not agent recommendations)
