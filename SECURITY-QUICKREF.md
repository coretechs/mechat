# Security Quick Reference — mechat.io

> **One-page cheat sheet for the next agent.** Full details in [`AUDIT-INDEX.md`](AUDIT-INDEX.md).

---

## Current Status (2026-12-17)

| Metric | Value |
|--------|-------|
| **Unit Tests** | 78/78 passing |
| **Browser Tests** | 50/50 passing |
| **CI** | ✅ Green (GitHub Actions) |
| **Security Posture** | 🟢 Strong |
| **Critical Bugs** | 0 (all fixed) |
| **Design Gaps** | 5 (documented, intentional) |

---

## Critical Findings — All Resolved

| Finding | Issue | Fix | Task |
|---------|-------|-----|------|
| X-1 | XSS via message text | `textContent` everywhere | 12 |
| X-2 | XSS via room names | Charset restriction | 12 |
| A-1 | Unthrottled password oracle | PBKDF2 + rate limit | 25 |
| A-2 | Message field injection | Field allowlist | 25 |
| A-5 | Missing security headers | CSP, nosniff, etc. | 25 |

---

## Design Gaps — Documented (Not Bugs)

| Gap | Impact | Mitigation |
|-----|--------|------------|
| **No forward secrecy** | Compromised key = all history | Would need Double Ratchet (24-36h) |
| **TOFU only** | First-connection MITM possible | TOFU detects changes after |
| **Plain HTTP** | Network attacker sees ciphertexts | TLS recommended for production |

---

## Cryptographic Stack

| Component | Algorithm |
|-----------|-----------|
| Key Exchange | Curve25519 ECDH |
| KDF (DM) | HKDF-SHA256 ("mechat-dm-v2") |
| KDF (Room) | PBKDF2-SHA256 (50k iterations) |
| Cipher | Counter-based XOR pad |
| MAC | HMAC-SHA256 (constant-time compare) |
| Random | `crypto.getRandomValues()` |

---

## Vendor Pin

```bash
# Verify Curve25519 library integrity
sha256sum -c evidence/curve25519.sha256
# Expected: f7d07979b7f08e926588567bf1a7183f25f2bbb55cd1390f2fa38bc042a424a5
```

---

## Test Commands

```bash
# Unit tests (78 suites)
npm test

# Browser tests (50 checks)
npm run test:browser

# Full suite
npm test && npm run test:browser
```

---

## Key Files

| File | Purpose |
|------|---------|
| `AUDIT-INDEX.md` | **Master audit index** (start here) |
| `AUDIT-SUMMARY.md` | Executive summary |
| `evidence/crypto-audit.md` | Round 1 crypto audit (390 lines) |
| `evidence/security-audit-2.md` | Rounds 2+4 findings (400+ lines) |
| `evidence/curve25519-deep-audit.md` | Library deep dive (400+ lines) |
| `DECISIONS.md` | All security decisions (append-only) |
| `LESSONS.md` | Failure → rule log |

---

## Rate Limits

| Event | Burst | Sustained |
|-------|-------|-----------|
| message | 10 | 5/sec |
| room (join/leave) | 10 | 1/6s |
| name | 5 | 1/6s |
| pubkey | 5 | 1/6s |
| filechunk | 64 | 100/sec |
| /messages/:room | 20 | 1/2s |

---

## Security Headers

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' fonts.googleapis.com; ...
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: same-origin
X-Powered-By: (removed)
```

---

## Before You Start Any Task

1. ✅ Read `AUDIT-INDEX.md` — Full audit history
2. ✅ Read `DECISIONS.md` — Security decisions
3. ✅ Read `LESSONS.md` — Avoid repeated failures
4. ✅ Run `npm test` — Baseline is green
5. ✅ Check `evidence/` — Find test outputs, probes

---

## If You Find a New Issue

1. **Probe first** — Verify it's real and observable
2. **Classify** — Bug (fix) vs Design Gap (document) vs Hygiene (optional)
3. **Create task contract** — `TASKS/<n>-<desc>.md` with acceptance criteria
4. **Add evidence** — Save probe output, test logs
5. **Update index** — Add your finding to `AUDIT-INDEX.md`

---

## Wire Format Changes?

- **Requires migration path** or hard cutoff
- **Document in DECISIONS.md** with rationale
- **Update tests** to verify new format
- **Cross-check with node.crypto** — External verification

---

## Crypto Modifications?

1. Check vendor pin (`curve25519.js`)
2. Verify wire formats (compatibility)
3. Cross-check with node.crypto
4. Run full test suite (78 + 50)
5. Log decision in `DECISIONS.md`

---

**Full details:** [`AUDIT-INDEX.md`](AUDIT-INDEX.md)
