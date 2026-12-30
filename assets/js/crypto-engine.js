(function (global) {
  "use strict";

  var SCHEMA_VERSION = "RS1";
  var encoder = new TextEncoder();
  var decoder = new TextDecoder();

  function getTodayIsoDate() {
    var d = new Date();
    var y = d.getFullYear();
    var m = String(d.getMonth() + 1).padStart(2, "0");
    var day = String(d.getDate()).padStart(2, "0");
    return y + "-" + m + "-" + day;
  }

  function getCurrentTimeStr() {
    var d = new Date();
    return (
      String(d.getHours()).padStart(2, "0") +
      ":" +
      String(d.getMinutes()).padStart(2, "0") +
      ":" +
      String(d.getSeconds()).padStart(2, "0")
    );
  }

  function generateFallbackNonce() {
    var bytes = new Uint8Array(4);
    global.crypto.getRandomValues(bytes);
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  function bytesToBase64Url(bytes) {
    var binary = "";
    for (var i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function base64UrlToBytes(b64u) {
    var padded = b64u.replace(/-/g, "+").replace(/_/g, "/");
    var rem = padded.length % 4;
    if (rem) {
      padded += "====".slice(rem);
    }
    var binary = atob(padded);
    var out = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }

  function bytesToHex(bytes) {
    var parts = [];
    for (var i = 0; i < bytes.length; i++) {
      parts.push(bytes[i].toString(16).padStart(2, "0"));
    }
    return parts.join("");
  }

  function sanitizeField(val) {
    return String(val == null ? "" : val).replace(/\|/g, "/").trim();
  }

  function formatFallbackCode(rawDigits) {
    var digits = String(rawDigits || "").replace(/\D/g, "").padStart(8, "0").slice(0, 8);
    return digits.slice(0, 4) + "-" + digits.slice(4, 8);
  }

  function serializeTicket(ticket) {
    var nonce = sanitizeField(ticket.nonce || "");
    var epoch = sanitizeField(ticket.issuedEpoch || "");
    if (ticket.type === "UTS") {
      return [
        "U",
        sanitizeField(ticket.utsNo),
        sanitizeField(ticket.date),
        sanitizeField(ticket.from).toUpperCase(),
        sanitizeField(ticket.to).toUpperCase(),
        sanitizeField(ticket.journeyType),
        sanitizeField(ticket.passengers),
        sanitizeField(ticket.fare),
        sanitizeField(ticket.counterId),
        sanitizeField(ticket.issuedAt),
        nonce,
        epoch
      ].join("|");
    }
    return [
      "P",
      sanitizeField(ticket.pnr),
      sanitizeField(ticket.trainNo),
      sanitizeField(ticket.date),
      sanitizeField(ticket.from).toUpperCase(),
      sanitizeField(ticket.to).toUpperCase(),
      sanitizeField(ticket.coach).toUpperCase(),
      sanitizeField(ticket.seat),
      sanitizeField(ticket.travelClass).toUpperCase(),
      sanitizeField(ticket.passengerName),
      sanitizeField(ticket.age),
      sanitizeField(ticket.fare),
      sanitizeField(ticket.counterId),
      sanitizeField(ticket.issuedAt),
      nonce,
      epoch
    ].join("|");
  }

  function deserializeTicket(bodyStr) {
    var parts = bodyStr.split("|");
    if (parts[0] === "U" && (parts.length === 10 || parts.length === 12)) {
      return {
        type: "UTS",
        utsNo: parts[1],
        id: parts[1],
        date: parts[2],
        from: parts[3],
        to: parts[4],
        journeyType: parts[5],
        passengers: Number(parts[6]) || 1,
        fare: Number(parts[7]) || 0,
        counterId: parts[8],
        issuedAt: parts[9],
        nonce: parts[10] || "",
        issuedEpoch: Number(parts[11]) || 0
      };
    }
    if (parts[0] === "P" && (parts.length === 14 || parts.length === 16)) {
      return {
        type: "PRS",
        pnr: parts[1],
        id: parts[1],
        trainNo: parts[2],
        date: parts[3],
        from: parts[4],
        to: parts[5],
        coach: parts[6],
        seat: parts[7],
        travelClass: parts[8],
        passengerName: parts[9],
        age: Number(parts[10]) || 0,
        fare: Number(parts[11]) || 0,
        counterId: parts[12],
        issuedAt: parts[13],
        nonce: parts[14] || "",
        issuedEpoch: Number(parts[15]) || 0
      };
    }
    throw new Error("Unrecognized ticket payload schema");
  }

  async function sha256Bytes(text) {
    var buf = await global.crypto.subtle.digest("SHA-256", encoder.encode(text));
    return new Uint8Array(buf);
  }

  async function deriveFallbackCode(canonicalInput, sigB64u) {
    var digest = await sha256Bytes("RS-FALLBACK-V1|" + canonicalInput + "|" + sigB64u);
    var num =
      ((digest[0] << 24) | (digest[1] << 16) | (digest[2] << 8) | digest[3]) >>> 0;
    return String(num % 100000000).padStart(8, "0");
  }

  var state = {
    initialized: false,
    kid: "",
    pinnedKids: [],
    algorithm: "",
    algorithmLabel: "",
    pqRoadmap: "v1 -> ML-DSA-65 ready",
    publicKey: null,
    privateKey: null,
    publicKeyB64u: "",
    publicKeyFingerprint: ""
  };

  async function generateKeypairInternal() {
    try {
      var kpEd = await global.crypto.subtle.generateKey(
        { name: "Ed25519" },
        true,
        ["sign", "verify"]
      );
      return {
        keyPair: kpEd,
        algorithm: "Ed25519",
        algorithmLabel: "Ed25519 (RFC 8032)"
      };
    } catch (_edErr) {
      var kpEc = await global.crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"]
      );
      return {
        keyPair: kpEc,
        algorithm: "ECDSA-P256",
        algorithmLabel: "ECDSA P-256 / SHA-256 (WebCrypto fallback)"
      };
    }
  }

  async function initHsm() {
    if (state.initialized) {
      return getPublicInfo();
    }
    if (!global.crypto || !global.crypto.subtle) {
      throw new Error("Web Crypto API is unavailable in this browser context.");
    }

    var today = getTodayIsoDate();
    state.kid = "IR-" + today + "-K1";
    state.pinnedKids = [state.kid];

    var generated = await generateKeypairInternal();
    state.algorithm = generated.algorithm;
    state.algorithmLabel = generated.algorithmLabel;
    state.publicKey = generated.keyPair.publicKey;
    state.privateKey = generated.keyPair.privateKey;

    var spki = await global.crypto.subtle.exportKey("spki", state.publicKey);
    var spkiBytes = new Uint8Array(spki);
    state.publicKeyB64u = bytesToBase64Url(spkiBytes);
    var fpBytes = new Uint8Array(
      await global.crypto.subtle.digest("SHA-256", spkiBytes)
    );
    state.publicKeyFingerprint = bytesToHex(fpBytes).slice(0, 16).toUpperCase();
    state.initialized = true;

    return getPublicInfo();
  }

  function getPublicInfo() {
    return {
      kid: state.kid,
      pinnedKids: state.pinnedKids.slice(),
      schemaVersion: SCHEMA_VERSION,
      algorithm: state.algorithm,
      algorithmLabel: state.algorithmLabel,
      pqRoadmap: state.pqRoadmap,
      publicKeyB64u: state.publicKeyB64u,
      publicKeyFingerprint: state.publicKeyFingerprint
    };
  }

  async function signWithKey(algo, privKey, dataBytes) {
    if (algo === "Ed25519") {
      return new Uint8Array(
        await global.crypto.subtle.sign({ name: "Ed25519" }, privKey, dataBytes)
      );
    }
    return new Uint8Array(
      await global.crypto.subtle.sign(
        { name: "ECDSA", hash: { name: "SHA-256" } },
        privKey,
        dataBytes
      )
    );
  }

  async function verifyRaw(sigBytes, dataBytes) {
    if (state.algorithm === "Ed25519") {
      return global.crypto.subtle.verify(
        { name: "Ed25519" },
        state.publicKey,
        sigBytes,
        dataBytes
      );
    }
    return global.crypto.subtle.verify(
      { name: "ECDSA", hash: { name: "SHA-256" } },
      state.publicKey,
      sigBytes,
      dataBytes
    );
  }

  async function signTicket(ticketData, options) {
    if (!state.initialized) {
      await initHsm();
    }
    var opts = options || {};
    var start = performance.now();

    var ticket = Object.assign({}, ticketData);
    if (!ticket.issuedAt) {
      ticket.issuedAt = getCurrentTimeStr();
    }
    if (!ticket.date) {
      ticket.date = getTodayIsoDate();
    }
    if (!ticket.nonce) {
      ticket.nonce =
        global.RailShieldSecurity && global.RailShieldSecurity.generateNonce
          ? global.RailShieldSecurity.generateNonce()
          : generateFallbackNonce();
    }
    if (!ticket.issuedEpoch) {
      ticket.issuedEpoch = Math.floor(Date.now() / 1000);
    }
    ticket.id = ticket.type === "UTS" ? ticket.utsNo : ticket.pnr;

    var kidToUse = opts.kid || state.kid;
    var algoToUse = opts.algorithm || state.algorithm;
    var privToUse = opts.privateKey || state.privateKey;

    var bodyStr = serializeTicket(ticket);
    var payloadB64u = bytesToBase64Url(encoder.encode(bodyStr));
    var canonicalInput = SCHEMA_VERSION + "|" + kidToUse + "|" + payloadB64u;
    var sigBytes = await signWithKey(algoToUse, privToUse, encoder.encode(canonicalInput));
    var sigB64u = bytesToBase64Url(sigBytes);
    var compactToken = canonicalInput + "|" + sigB64u;
    var fallbackCode = await deriveFallbackCode(canonicalInput, sigB64u);

    var signMs = performance.now() - start;

    return {
      ticket: ticket,
      schemaVersion: SCHEMA_VERSION,
      kid: kidToUse,
      algorithm: state.algorithmLabel,
      payloadB64u: payloadB64u,
      sigB64u: sigB64u,
      compactToken: compactToken,
      fallbackCode: fallbackCode,
      fallbackFormatted: formatFallbackCode(fallbackCode),
      byteLength: encoder.encode(compactToken).length,
      signMs: signMs
    };
  }

  async function signWithRogueKey(ticketData, rogueKid) {
    if (!state.initialized) {
      await initHsm();
    }
    var rogue = await generateKeypairInternal();
    var spki = await global.crypto.subtle.exportKey("spki", rogue.keyPair.publicKey);
    var fpBytes = new Uint8Array(await global.crypto.subtle.digest("SHA-256", spki));
    var signed = await signTicket(ticketData, {
      kid: rogueKid || "IR-ROGUE-FAKE-K9",
      algorithm: rogue.algorithm,
      privateKey: rogue.keyPair.privateKey
    });
    signed.rogueFingerprint = bytesToHex(fpBytes).slice(0, 16).toUpperCase();
    return signed;
  }

  /* Signed Offline Revocation List */
  function canonicalizeRevocationEntries(entries) {
    var sorted = (entries || []).slice().sort(function (a, b) {
      return String(a.id).localeCompare(String(b.id));
    });
    return JSON.stringify(sorted);
  }

  async function signRevocationList(entries) {
    if (!state.initialized) {
      await initHsm();
    }
    var start = performance.now();
    var payloadJson = canonicalizeRevocationEntries(entries);
    var canonical = "RS-REV-V1|" + state.kid + "|" + payloadJson;
    var sigBytes = await signWithKey(state.algorithm, state.privateKey, encoder.encode(canonical));
    var sigB64u = bytesToBase64Url(sigBytes);
    return {
      kid: state.kid,
      count: (entries || []).length,
      payloadJson: payloadJson,
      sigB64u: sigB64u,
      byteLength: encoder.encode(canonical).length,
      signedAt: getCurrentTimeStr(),
      signMs: performance.now() - start
    };
  }

  async function verifyRevocationList(entries, sigB64u, kid) {
    if (!state.initialized) {
      await initHsm();
    }
    var start = performance.now();
    if (state.pinnedKids.indexOf(kid) === -1) {
      return {
        valid: false,
        reason: "UNPINNED_REV_KID",
        verifyMs: performance.now() - start,
        message: "Revocation list Key ID '" + kid + "' is not pinned."
      };
    }
    var payloadJson = canonicalizeRevocationEntries(entries);
    var canonical = "RS-REV-V1|" + kid + "|" + payloadJson;
    var ok = false;
    try {
      var sigBytes = base64UrlToBytes(sigB64u);
      ok = await verifyRaw(sigBytes, encoder.encode(canonical));
    } catch (_err) {
      ok = false;
    }
    return {
      valid: ok,
      reason: ok ? "REV_LIST_AUTHENTIC" : "REV_LIST_TAMPERED",
      kid: kid,
      verifyMs: performance.now() - start,
      message: ok
        ? "Offline Pre-Departure Revocation List HSM signature verified intact."
        : "Revocation List HSM signature FAILED — list was modified or a cancelled PNR was deleted!"
    };
  }

  async function verifyToken(tokenString) {
    if (!state.initialized) {
      await initHsm();
    }
    var start = performance.now();
    var trimmed = String(tokenString == null ? "" : tokenString).trim();

    // Strict input sanitization & schema check BEFORE decoding or crypto
    if (global.RailShieldSecurity && global.RailShieldSecurity.validateRawTokenInput) {
      var guard = global.RailShieldSecurity.validateRawTokenInput(trimmed);
      if (!guard.ok) {
        return {
          valid: false,
          blockedByGuard: true,
          reason: guard.code,
          message: guard.message,
          verifyMs: performance.now() - start
        };
      }
    }

    var parts = trimmed.split("|");
    if (parts.length !== 4) {
      return {
        valid: false,
        reason: "MALFORMED_TOKEN",
        message: "Token must follow RS1|<KID>|<PAYLOAD>|<SIGNATURE> format.",
        verifyMs: performance.now() - start
      };
    }

    var version = parts[0];
    var kid = parts[1];
    var payloadB64u = parts[2];
    var sigB64u = parts[3];

    if (version !== SCHEMA_VERSION) {
      return {
        valid: false,
        reason: "VERSION_MISMATCH",
        message: "Unsupported schema version '" + version + "'. Expected " + SCHEMA_VERSION + ".",
        verifyMs: performance.now() - start
      };
    }

    // Strict Key Pinning allow-list check
    if (state.pinnedKids.indexOf(kid) === -1) {
      return {
        valid: false,
        blockedByPinning: true,
        reason: "UNPINNED_KID",
        kid: kid,
        message:
          "Key Pinning rejected KID '" +
          kid +
          "' — only pinned CRIS HSM key (" +
          state.kid +
          ") is trusted.",
        verifyMs: performance.now() - start
      };
    }

    var sigBytes;
    var bodyStr;
    var ticket;
    try {
      sigBytes = base64UrlToBytes(sigB64u);
      var payloadBytes = base64UrlToBytes(payloadB64u);
      bodyStr = decoder.decode(payloadBytes);
      ticket = deserializeTicket(bodyStr);
    } catch (_parseErr) {
      return {
        valid: false,
        reason: "DECODE_ERROR",
        kid: kid,
        message: "Payload or signature bytes are corrupted or tampered.",
        verifyMs: performance.now() - start
      };
    }

    // Strict decoded ticket schema validation
    if (global.RailShieldSecurity && global.RailShieldSecurity.validateTicketSchema) {
      var schemaCheck = global.RailShieldSecurity.validateTicketSchema(ticket);
      if (!schemaCheck.ok) {
        return {
          valid: false,
          blockedByGuard: true,
          reason: schemaCheck.code,
          kid: kid,
          ticket: null,
          message: schemaCheck.message,
          verifyMs: performance.now() - start
        };
      }
    }

    var canonicalInput = version + "|" + kid + "|" + payloadB64u;
    var isValid = false;
    try {
      isValid = await verifyRaw(sigBytes, encoder.encode(canonicalInput));
    } catch (_verifyErr) {
      isValid = false;
    }

    var fallbackCode = await deriveFallbackCode(canonicalInput, sigB64u);
    var verifyMs = performance.now() - start;

    if (!isValid) {
      return {
        valid: false,
        reason: "INVALID_SIGNATURE",
        kid: kid,
        ticket: ticket,
        fallbackCode: fallbackCode,
        fallbackFormatted: formatFallbackCode(fallbackCode),
        message: "Cryptographic signature verification FAILED. Ticket data was forged or altered after signing.",
        verifyMs: verifyMs
      };
    }

    return {
      valid: true,
      reason: "SIGNATURE_VALID",
      kid: kid,
      algorithm: state.algorithmLabel,
      ticket: ticket,
      compactToken: trimmed,
      fallbackCode: fallbackCode,
      fallbackFormatted: formatFallbackCode(fallbackCode),
      verifyMs: verifyMs
    };
  }

  function tamperPayload(compactToken, mutatorFn) {
    var parts = String(compactToken || "").trim().split("|");
    if (parts.length !== 4) {
      return compactToken;
    }
    var bodyBytes = base64UrlToBytes(parts[2]);
    var bodyStr = decoder.decode(bodyBytes);
    var ticket = deserializeTicket(bodyStr);
    mutatorFn(ticket);
    var alteredBody = serializeTicket(ticket);
    var alteredB64u = bytesToBase64Url(encoder.encode(alteredBody));
    return parts[0] + "|" + parts[1] + "|" + alteredB64u + "|" + parts[3];
  }

  global.RailShieldCrypto = {
    initHsm: initHsm,
    getPublicInfo: getPublicInfo,
    signTicket: signTicket,
    signWithRogueKey: signWithRogueKey,
    signRevocationList: signRevocationList,
    verifyRevocationList: verifyRevocationList,
    verifyToken: verifyToken,
    tamperPayload: tamperPayload,
    formatFallbackCode: formatFallbackCode,
    getTodayIsoDate: getTodayIsoDate,
    getCurrentTimeStr: getCurrentTimeStr
  };
})(window);
