# RailShield — Anti-Counterfeit Railway Ticketing PoC

**Indian Railways RailTech Challenge · Problem Statement `IC0000000192`**
> *"Printing of tickets which cannot be counterfeit/forged"*

RailShield is a 100% client-side, zero-dependency **Proof-of-Concept (PoC)** web application built with **pure HTML, CSS, and Vanilla JavaScript**. It demonstrates counter-speed cryptographic ticket signing, copy-evident QR code printing, and completely offline TTE verification — with **zero backend, zero external CDNs, zero external web fonts, and zero bytes uploaded**.

---

## Core Architecture

```text
[PRS / UTS Counter]                          [TTE Handheld — Airplane Mode]
       │                                              │
  CRIS HSM Keypair                             Cached Public Key (KID)
  (Ed25519 / ECDSA P-256)                      + Pre-Departure Revocation (<50 KB)
  + Daily Rotating KID                         + Local First-Scan Lock Log
       │                                              │
  Compact Signed Payload  ──► QR Code (V15-H) ──►  Offline Verify (<10 ms)
  RS1|<KID>|<DATA>|<SIG>       + Micro-Dot Border     ├─ Authentic (Green)
  + 8-Digit Fallback Code      + Print / PNG          ├─ Tampered / Forged (Red)
                                                      ├─ Cancelled / Revoked (Red)
                                                      ├─ Coach/Train/Date Mismatch (Amber)
                                                      └─ Duplicate / Twin Photocopy (Amber/Red)
```

### Key Features
1. **Tab 1 — Ticket Counter (PRS / UTS Issuer)**
   - One-click Indian Railways presets (e.g., `12344 Darjeeling Mail: NJP → SDAH, S2-42`, `UTS General: SGUJ → NJP, ₹15`).
   - Real Web Crypto API digital signatures (`Ed25519` when supported, automatic seamless fallback to `ECDSA P-256 / SHA-256`).
   - Daily rotating Key ID (`KID`, e.g., `IR-2026-12-30-K1`) and versioned schema (`RS1`, crypto-agile for future Post-Quantum `ML-DSA` upgrade).
   - Pure JS **QR Code Generator (Byte mode, Error Correction Level H — 30% damage recovery)** with a **Copy-Evident Micro-Dot Anti-Photocopy Border**.
   - Deterministic **8-digit Signed Fallback Auth Code** derived from the signature for torn/wet QR recovery.
   - Live signing + QR latency readout, **Send to TTE Scanner**, **Download Ticket PNG**, **Cancel Ticket (Revoke)**, and **Print Preview**.

2. **Tab 2 — TTE Handheld Verifier (100% Offline)**
   - Active Duty Bar (`Train No.`, `Date`, `Current Coach`).
   - 3 input modes: Verified Ticket Queue / Paste Payload, Camera / Image QR Scan (`BarcodeDetector` API with graceful fallback), and 8-digit Fallback Code recovery.
   - Instant verdict cards displaying cryptographically signed truth + operational protocols for both **Reserved (PRS)** and **Unreserved (UTS)** twin-photocopy conflicts.
   - Collapsible **Offline Sync Drawer** showing the cached CRIS HSM public key, Pre-Departure Revocation List (`< 50 KB`), and local scan audit log.

3. **Tab 3 — Security & Fraud Simulator (`Ticket Fraud (6)` | `Cyber Attacks (6)`)**
   - **Ticket Fraud (6):**
     1. Blade / Photoshop Edit Attack (`₹15 → ₹1500` tamper caught immediately)
     2. Cancel-After-Print Scam (matched against HSM-signed offline revocation list)
     3. Twin Photocopy — Reserved Coach S6 vs S2 (Govt ID protocol protecting genuine passenger)
     4. Twin Photocopy — Unreserved Front vs Last Coach (Moiré blur + nail-scratch check + RPF/Exit-Gate alert simulation)
     5. Wrong Train / Expired Ticket (auto date/train rejection)
     6. Torn / Wet QR Recovery (8-digit Signed Fallback Auth Code)
   - **Cyber Attacks (6) + National Security Posture Banner:**
     1. XSS / Script Injection Payload (blocked before parsing/DOM by strict schema sanitizer & CSP)
     2. Fake / Spoofed HSM Key Attack (rejected by pinned CRIS HSM Key ID & SPKI fingerprint)
     3. Offline Revocation List Tampering (MITM caught by HSM signature on the cancelled PNR list)
     4. 8-Digit Fallback Brute-Force Flood (5-attempt rate limit → 30s lockout cooldown)
     5. Replay & Clock-Spoof Attack (unique nonce + future timestamp skew guard)
     6. Audit Log Insider Tamper (SHA-256 WORM hash-chain flags exact broken block index)

---

## Security & Privacy Hygiene
- **Defense-in-Depth (`assets/js/security-guard.js`):**
  - Strict input sanitization & payload schema validation (`<= 1024 bytes`, charset whitelist, script/HTML injection rejection).
  - Anti-replay cryptographic `nonce` + timestamp window (`+5 min` max future skew).
  - Key pinning allow-list for daily rotating `KID`s.
  - HSM-signed offline Pre-Departure Revocation List integrity verification.
  - Rate-limiting guard on the 8-digit fallback code (5 failures / 60s → 30s lockout).
  - Append-only SHA-256 hash-chained **WORM Audit Log** with live integrity check.
- Strict Content Security Policy (`default-src 'self'; connect-src 'none'; img-src 'self' data: blob:; style-src 'self'; script-src 'self'; worker-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none';`).
- Zero inline `<script>`, zero `style=""` attributes, zero `on*=` handlers, zero JS `.style.` mutations, and zero `innerHTML` usage.
- Only theme preference (`railshield-theme`) is persisted in `localStorage`.
- Service Worker (`sw.js`) precaches all static `./` assets for true **Airplane Mode** PWA operation.

---

## Running Locally

Serve the folder with any static HTTP server (for example, Python's built-in server) on port `5007`:

```powershell
cd C:\Users\Bivek2002\.gemini\antigravity\scratch\railshield
python -m http.server 5007 --bind 127.0.0.1
```

Then open `http://127.0.0.1:5007` in your browser. All asset paths are relative (`./assets/...`), so the app also works identically under a subpath such as GitHub Pages (`/railshield/`).

---

## License
MIT © 2026 Bivek Thapa
