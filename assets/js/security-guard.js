(function (global) {
  "use strict";

  var MAX_PAYLOAD_BYTES = 1024;
  var MAX_FUTURE_SKEW_SEC = 300; // 5 minutes clock skew allowance
  var RATE_LIMIT_MAX_FAILS = 5;
  var RATE_LIMIT_WINDOW_MS = 60000;
  var RATE_LIMIT_LOCKOUT_MS = 30000;
  var GENESIS_HASH = "0".repeat(64);

  var encoder = new TextEncoder();

  var INJECTION_PATTERNS = [
    /<\s*script/i,
    /<\s*\/?\s*(img|svg|iframe|object|embed|style|link|meta|body|div)\b/i,
    /javascript\s*:/i,
    /vbscript\s*:/i,
    /data\s*:\s*text\/html/i,
    /\bon[a-z]+\s*=/i,
    /\beval\s*\(/i,
    /\bdocument\s*\./i,
    /\bwindow\s*\./i,
    /[<>]/
  ];

  var SAFE_TOKEN_FORMAT = /^[A-Za-z0-9._|\-]+$/;
  var SAFE_FIELD_PATTERNS = {
    pnr: /^[A-Za-z0-9\-]{4,14}$/,
    station: /^[A-Z0-9]{2,6}$/,
    trainNo: /^[0-9]{3,6}$/,
    date: /^\d{4}-\d{2}-\d{2}$/,
    coach: /^[A-Z0-9]{1,6}$/,
    seat: /^[0-9A-Z]{1,4}$/,
    counterId: /^[A-Z0-9\-]{3,20}$/,
    passengerName: /^[A-Za-z0-9 .'\-]{1,40}$/,
    nonce: /^[a-f0-9]{6,16}$/i
  };

  function generateNonce() {
    var bytes = new Uint8Array(4);
    global.crypto.getRandomValues(bytes);
    var hex = "";
    for (var i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    return hex;
  }

  function hasInjectionPattern(str) {
    var text = String(str == null ? "" : str);
    if (/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/.test(text)) {
      return { flagged: true, rule: "CONTROL_CHAR_REJECTED" };
    }
    for (var i = 0; i < INJECTION_PATTERNS.length; i++) {
      if (INJECTION_PATTERNS[i].test(text)) {
        return { flagged: true, rule: "XSS_OR_SCRIPT_INJECTION_BLOCKED" };
      }
    }
    return { flagged: false, rule: "OK" };
  }

  function validateRawTokenInput(rawInput) {
    var raw = String(rawInput == null ? "" : rawInput).trim();
    if (!raw) {
      return { ok: false, code: "EMPTY_PAYLOAD", message: "Payload is empty." };
    }

    var byteLen = encoder.encode(raw).length;
    if (byteLen > MAX_PAYLOAD_BYTES) {
      return {
        ok: false,
        code: "PAYLOAD_OVERSIZED",
        message: "Payload size (" + byteLen + " bytes) exceeds strict " + MAX_PAYLOAD_BYTES + "-byte limit."
      };
    }

    var inj = hasInjectionPattern(raw);
    if (inj.flagged) {
      return {
        ok: false,
        code: inj.rule,
        message: "Blocked suspicious script or HTML injection pattern before parsing or DOM rendering."
      };
    }

    if (!SAFE_TOKEN_FORMAT.test(raw)) {
      return {
        ok: false,
        code: "INVALID_CHARSET",
        message: "Payload contains disallowed characters outside RS1 token charset."
      };
    }

    var parts = raw.split("|");
    if (parts.length !== 4) {
      return {
        ok: false,
        code: "MALFORMED_SCHEMA",
        message: "Token must strictly match RS1|<KID>|<PAYLOAD>|<SIGNATURE>."
      };
    }

    return { ok: true, token: raw, byteLength: byteLen, parts: parts };
  }

  function validateTicketSchema(ticket) {
    if (!ticket || typeof ticket !== "object") {
      return { ok: false, code: "INVALID_OBJECT", message: "Decoded ticket is invalid." };
    }

    var fieldsToScan = [
      ticket.id,
      ticket.from,
      ticket.to,
      ticket.counterId,
      ticket.passengerName || "",
      ticket.coach || "",
      ticket.trainNo || ""
    ];
    for (var i = 0; i < fieldsToScan.length; i++) {
      var check = hasInjectionPattern(fieldsToScan[i]);
      if (check.flagged) {
        return {
          ok: false,
          code: check.rule,
          message: "Blocked injection attempt detected inside decoded ticket field."
        };
      }
    }

    if (!SAFE_FIELD_PATTERNS.pnr.test(String(ticket.id || ""))) {
      return { ok: false, code: "BAD_TICKET_ID", message: "Ticket ID fails schema regex." };
    }
    if (!SAFE_FIELD_PATTERNS.station.test(String(ticket.from || "")) || !SAFE_FIELD_PATTERNS.station.test(String(ticket.to || ""))) {
      return { ok: false, code: "BAD_STATION", message: "Station codes fail schema regex." };
    }
    if (!SAFE_FIELD_PATTERNS.date.test(String(ticket.date || ""))) {
      return { ok: false, code: "BAD_DATE", message: "Journey date must be YYYY-MM-DD." };
    }
    if (!(Number(ticket.fare) > 0 && Number(ticket.fare) <= 100000)) {
      return { ok: false, code: "BAD_FARE", message: "Ticket fare out of allowed bounds." };
    }
    if (ticket.type === "PRS") {
      if (!SAFE_FIELD_PATTERNS.trainNo.test(String(ticket.trainNo || ""))) {
        return { ok: false, code: "BAD_TRAIN", message: "Train number fails schema regex." };
      }
      if (!SAFE_FIELD_PATTERNS.coach.test(String(ticket.coach || ""))) {
        return { ok: false, code: "BAD_COACH", message: "Coach code fails schema regex." };
      }
      if (!SAFE_FIELD_PATTERNS.passengerName.test(String(ticket.passengerName || ""))) {
        return { ok: false, code: "BAD_PASSENGER", message: "Passenger name contains disallowed characters." };
      }
    }
    if (ticket.nonce && !SAFE_FIELD_PATTERNS.nonce.test(String(ticket.nonce))) {
      return { ok: false, code: "BAD_NONCE", message: "Anti-replay nonce format is invalid." };
    }

    return { ok: true };
  }

  /* Anti-Replay Nonce & Timestamp Window */
  var seenNonces = Object.create(null);

  function checkTimestampAndNonce(ticket, opts) {
    var options = opts || {};
    var nowSec = Math.floor(Date.now() / 1000);
    if (typeof ticket.issuedEpoch === "number" && ticket.issuedEpoch > 0) {
      var delta = ticket.issuedEpoch - nowSec;
      if (delta > MAX_FUTURE_SKEW_SEC) {
        return {
          ok: false,
          code: "FUTURE_CLOCK_SPOOF",
          message:
            "Issued timestamp is " +
            Math.round(delta / 60) +
            " min in the future (exceeds +" +
            MAX_FUTURE_SKEW_SEC +
            "s clock-skew policy)."
        };
      }
    }

    if (options.enforceNonceReplay && ticket.nonce) {
      if (seenNonces[ticket.nonce]) {
        return {
          ok: false,
          code: "REPLAY_NONCE_DETECTED",
          message:
            "Captured raw payload nonce (" +
            ticket.nonce +
            ") was already consumed at " +
            seenNonces[ticket.nonce] +
            "."
        };
      }
      seenNonces[ticket.nonce] = new Date().toTimeString().slice(0, 8);
    }

    return { ok: true };
  }

  function markNonceSeen(nonce) {
    if (nonce) {
      seenNonces[nonce] = new Date().toTimeString().slice(0, 8);
    }
  }

  function resetNonces() {
    seenNonces = Object.create(null);
  }

  /* Brute-Force / Rate-Limit Guard for 8-Digit Fallback Code */
  var rateState = {
    failures: [],
    lockedUntil: 0
  };

  function getRateLimitStatus() {
    var now = Date.now();
    rateState.failures = rateState.failures.filter(function (ts) {
      return now - ts < RATE_LIMIT_WINDOW_MS;
    });
    if (rateState.lockedUntil > now) {
      return {
        locked: true,
        remainingSec: Math.ceil((rateState.lockedUntil - now) / 1000),
        attemptsUsed: rateState.failures.length,
        maxAttempts: RATE_LIMIT_MAX_FAILS
      };
    }
    return {
      locked: false,
      remainingSec: 0,
      attemptsUsed: rateState.failures.length,
      maxAttempts: RATE_LIMIT_MAX_FAILS
    };
  }

  function recordFallbackFailure() {
    var now = Date.now();
    rateState.failures.push(now);
    rateState.failures = rateState.failures.filter(function (ts) {
      return now - ts < RATE_LIMIT_WINDOW_MS;
    });
    if (rateState.failures.length >= RATE_LIMIT_MAX_FAILS) {
      rateState.lockedUntil = now + RATE_LIMIT_LOCKOUT_MS;
    }
    return getRateLimitStatus();
  }

  function recordFallbackSuccess() {
    rateState.failures = [];
    rateState.lockedUntil = 0;
  }

  function resetRateLimit() {
    rateState.failures = [];
    rateState.lockedUntil = 0;
  }

  /* Tamper-Evident WORM Audit Log (SHA-256 Hash-Chained Ledger) */
  async function sha256Hex(text) {
    var buf = await global.crypto.subtle.digest("SHA-256", encoder.encode(text));
    var bytes = new Uint8Array(buf);
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  async function computeEntryHash(entry) {
    var canonical = [
      String(entry.index),
      String(entry.timestamp),
      String(entry.eventType),
      String(entry.subject),
      String(entry.outcome),
      String(entry.detail),
      String(entry.prevHash)
    ].join("|");
    return sha256Hex(canonical);
  }

  async function appendWormEntry(ledger, eventType, subject, outcome, detail) {
    var prevHash = ledger.length === 0 ? GENESIS_HASH : ledger[ledger.length - 1].entryHash;
    var entry = {
      index: ledger.length,
      timestamp: new Date().toTimeString().slice(0, 8),
      eventType: String(eventType || "EVENT"),
      subject: String(subject || "—"),
      outcome: String(outcome || "INFO"),
      detail: String(detail || ""),
      prevHash: prevHash,
      entryHash: ""
    };
    entry.entryHash = await computeEntryHash(entry);
    ledger.push(entry);
    return entry;
  }

  async function verifyWormChain(ledger) {
    var start = performance.now();
    if (!Array.isArray(ledger) || ledger.length === 0) {
      return {
        valid: true,
        totalEntries: 0,
        brokenIndex: -1,
        verifyMs: performance.now() - start,
        message: "Audit ledger initialized at genesis (0 blocks)."
      };
    }

    var expectedPrev = GENESIS_HASH;
    for (var i = 0; i < ledger.length; i++) {
      var e = ledger[i];
      if (e.index !== i || e.prevHash !== expectedPrev) {
        return {
          valid: false,
          totalEntries: ledger.length,
          brokenIndex: i,
          expectedHash: expectedPrev,
          actualHash: e.prevHash,
          verifyMs: performance.now() - start,
          message: "Chain linkage broken at block #" + i + " (prevHash mismatch)."
        };
      }
      var recomputed = await computeEntryHash(e);
      if (recomputed !== e.entryHash) {
        return {
          valid: false,
          totalEntries: ledger.length,
          brokenIndex: i,
          expectedHash: recomputed,
          actualHash: e.entryHash,
          verifyMs: performance.now() - start,
          message:
            "Tampering detected in block #" +
            i +
            " (" +
            e.eventType +
            " · " +
            e.subject +
            ") — SHA-256 mismatch!"
        };
      }
      expectedPrev = e.entryHash;
    }

    return {
      valid: true,
      totalEntries: ledger.length,
      brokenIndex: -1,
      headHash: expectedPrev,
      verifyMs: performance.now() - start,
      message: "All " + ledger.length + " WORM audit block(s) verified intact from genesis."
    };
  }

  global.RailShieldSecurity = {
    MAX_PAYLOAD_BYTES: MAX_PAYLOAD_BYTES,
    MAX_FUTURE_SKEW_SEC: MAX_FUTURE_SKEW_SEC,
    RATE_LIMIT_MAX_FAILS: RATE_LIMIT_MAX_FAILS,
    GENESIS_HASH: GENESIS_HASH,
    generateNonce: generateNonce,
    hasInjectionPattern: hasInjectionPattern,
    validateRawTokenInput: validateRawTokenInput,
    validateTicketSchema: validateTicketSchema,
    checkTimestampAndNonce: checkTimestampAndNonce,
    markNonceSeen: markNonceSeen,
    resetNonces: resetNonces,
    getRateLimitStatus: getRateLimitStatus,
    recordFallbackFailure: recordFallbackFailure,
    recordFallbackSuccess: recordFallbackSuccess,
    resetRateLimit: resetRateLimit,
    appendWormEntry: appendWormEntry,
    verifyWormChain: verifyWormChain
  };
})(window);
