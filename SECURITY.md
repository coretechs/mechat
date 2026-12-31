# Security model and audit notes

This file records the threat model, the cryptographic design, and the known
residual risks for `mechat`. Keep it updated whenever key derivation, message
formats, or transport assumptions change; a squashed git history must not
erase the security record.

## Protected against

- **Network observer / malicious relay server reading password-protected
  room messages**: the server stores only ciphertext, the room salt, and a
  domain-separated verifier. The encryption key is derived client-side from
  the room password with PBKDF2-HMAC-SHA256 (600,000 iterations) and HKDF-SHA256
  (`mechat-room-enc-v1`); the verifier uses a separate HKDF domain
  (`mechat-room-auth-v1`) and is never sufficient to decrypt messages.
- **Tampering with message context**: message MACs authenticate recipient,
  type, message id, sender, and timestamp; file MACs authenticate endpoints,
  chunk sequence, and declared size/start. Encryption and MAC keys are
  independent HKDF subkeys per purpose.
- **Naive replay/duplicate delivery**: clients reject duplicate message IDs
  per conversation.
- **Malformed public keys**: native WebCrypto and OpenSSL validate 97-byte
  uncompressed P-384 public points, curve membership, and the derived secret.
  P-384 has cofactor one, avoiding small-subgroup edge cases.
- **Silent identity-key swaps**: the full P-384 public key is pinned locally
  and a 128-bit fingerprint is displayed. A changed key blocks DMs/file
  transfers until the user explicitly trusts the new key.
- **Credential leakage through URLs**: room-history requests use the
  `X-Mechat-Room-Verifier` request header; query-string verifiers are rejected.
- **Online password guessing**: join failures and history reads are rate
  limited per IP and per room.
- **Misdirected same-origin sockets**: handshake Origin is checked, and the
  app sets CSP, `X-Frame-Options`, `nosniff`, referrer policy, and HSTS. The
  server fails closed (exits) on uncaught exceptions.

## Known residual risks

1. **Offline dictionary attack on password-protected rooms (High, bounded by
   password strength and KDF cost).** The server stores the verifier and salt,
   and the verifier is sent during the join handshake. Anyone who obtains
   them can test password guesses offline. The 600,000-iteration PBKDF2 cost
   raises the work factor substantially, but it is not a substitute for a
   strong password or a PAKE/random-key design.
2. **Open rooms are public, not confidential.** `#general` and any room
   created with an empty password use the fixed all-zero salt and a key
   constant shipped in the client bundle. The server and any observer can
   derive it. The UI labels these rooms `public`; do not use them for secrets.
3. **No forward secrecy or membership-change rekeying.** Room keys are derived
   from the room password and do not rotate when members leave. DM secrets
   come from static P-384 identity keys with no ratchet. A compromised
   long-term key or cracked room password can expose past and future traffic.
4. **No PAKE / true server-independent room keys (Tier 3).** Eliminating the
   offline attack requires a PAKE (e.g. SPAKE2/OPAQUE) or a random per-room
   key distributed over pairwise-authenticated channels with epoch rotation
   on membership changes.
5. **Hand-rolled pad+HMAC construction.** The message/file cipher is a
   SHA-256 counter-mode XOR pad with HMAC-SHA256 (encrypt-then-MAC). Subkeys
   are domain-separated, but adopting a vetted AEAD
   (XChaCha20-Poly1305/AES-GCM) is still recommended. Identity ECDH uses
   native P-384 WebCrypto/OpenSSL; P-384 is a classical algorithm and does
   not provide post-quantum security.
6. **Identity keys are stored in plaintext `localStorage`.** XSS on the origin
   can read them. A passphrase-wrapped or non-extractable keystore would
   reduce this exposure.
7. **Replay protection is client-side only.** A malicious server can replay
   old packets to clients that have lost their in-memory seen-id state (for
   example after a reload); bounded dedupe state is kept per session.
8. **The server can drop, delay, or reorder traffic.** Authentication detects
   tampering with sender/timestamp/content, but availability is not protected.

## Verification checklist

Run `npm test` and `npm run test:browser`. Security-sensitive changes should
also re-check, by execution against the shipped bundle:

- verifier cannot decrypt room ciphertext; encryption key can;
- encryption and MAC subkeys differ and wrong sender/timestamp fails MAC;
- PBKDF2 iteration floor is enforced and matches the Node reference;
- malformed/off-curve P-384 public keys and degenerate shared secrets are
  rejected, and browser ECDH/HKDF matches the Node reference;
- changed peer fingerprints block messaging until explicit trust;
- room-history verifier is rejected in the query string and accepted only
  in the header;
- corrupted file chunks abort the transfer; metadata size/start tampering
  drops the begin.
