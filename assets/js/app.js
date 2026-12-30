(function () {
  "use strict";

  var Security = window.RailShieldSecurity;
  var Crypto = window.RailShieldCrypto;
  var QR = window.RailShieldQR;

  var state = {
    activeTab: "counter",
    simSubTab: "fraud",
    ticketType: "PRS",
    currentIssued: null,
    issuedList: [],
    issuedById: Object.create(null),
    issuedByFallback: Object.create(null),
    revocationMap: Object.create(null),
    revocationSignedBundle: null, // { kid, sigB64u, count, signedAt, byteLength }
    scanLocks: Object.create(null),
    wormLedger: [],               // append-only SHA-256 hash-chained blocks
    lastSimToken: "",
    lastProof: null,
    cameraStream: null,
    cameraRafId: null,
    rateTimerId: null
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  var toastTimer = null;
  function showToast(message, variant) {
    var banner = byId("toast-banner");
    banner.textContent = message;
    banner.className = "toast-banner no-print";
    if (variant === "error") banner.classList.add("is-error");
    if (variant === "warning") banner.classList.add("is-warning");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      banner.classList.add("is-hidden");
    }, 4000);
  }

  function getOffsetIsoDate(offsetDays) {
    var d = new Date();
    d.setDate(d.getDate() + offsetDays);
    var y = d.getFullYear();
    var m = String(d.getMonth() + 1).padStart(2, "0");
    var day = String(d.getDate()).padStart(2, "0");
    return y + "-" + m + "-" + day;
  }

  function randomDigits(len) {
    var arr = new Uint8Array(len);
    window.crypto.getRandomValues(arr);
    var out = "";
    for (var i = 0; i < len; i++) {
      out += String(arr[i] % 10);
    }
    return out;
  }

  function getRevocationEntries() {
    var keys = Object.keys(state.revocationMap);
    var list = [];
    for (var i = 0; i < keys.length; i++) {
      list.push(state.revocationMap[keys[i]]);
    }
    return list;
  }

  async function reSignRevocationList() {
    var entries = getRevocationEntries();
    state.revocationSignedBundle = await Crypto.signRevocationList(entries);
    refreshSyncDrawer();
  }

  async function logWorm(eventType, subject, outcome, detail) {
    var entry = await Security.appendWormEntry(
      state.wormLedger,
      eventType,
      subject,
      outcome,
      detail
    );
    refreshSyncDrawer();
    return entry;
  }

  /* Theme Toggle (only theme persisted in localStorage) */
  function syncThemeButton() {
    var isDark = document.documentElement.getAttribute("data-theme") === "dark";
    byId("theme-toggle-text").textContent = isDark ? "Light" : "Dark";
  }

  function toggleTheme() {
    var current = document.documentElement.getAttribute("data-theme");
    var next = current === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try {
      window.localStorage.setItem("railshield-theme", next);
    } catch (_err) {
      // Ignore storage errors
    }
    syncThemeButton();
  }

  /* Main Tabs */
  function switchTab(tabName) {
    state.activeTab = tabName;
    var buttons = document.querySelectorAll(".tab-btn");
    var panels = document.querySelectorAll(".tab-panel");
    for (var i = 0; i < buttons.length; i++) {
      var active = buttons[i].getAttribute("data-tab") === tabName;
      buttons[i].classList.toggle("is-active", active);
      buttons[i].setAttribute("aria-selected", active ? "true" : "false");
    }
    for (var j = 0; j < panels.length; j++) {
      var match = panels[j].id === "panel-" + tabName;
      panels[j].classList.toggle("is-active", match);
    }
    if (tabName !== "verifier") {
      stopCameraScan();
    }
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  /* Simulator Sub-Tabs */
  function switchSimSubTab(subTab) {
    state.simSubTab = subTab;
    var isFraud = subTab === "fraud";
    byId("sim-tab-fraud").classList.toggle("is-active", isFraud);
    byId("sim-tab-fraud").setAttribute("aria-selected", isFraud ? "true" : "false");
    byId("sim-tab-cyber").classList.toggle("is-active", !isFraud);
    byId("sim-tab-cyber").setAttribute("aria-selected", !isFraud ? "true" : "false");
    byId("sim-view-fraud").classList.toggle("is-hidden", !isFraud);
    byId("sim-view-cyber").classList.toggle("is-hidden", isFraud);
  }

  /* Rate-Limit UI Ticker */
  function syncRateLimitUi() {
    var status = Security.getRateLimitStatus();
    var msg = byId("fallback-rate-status");
    var btn = byId("btn-verify-fallback");
    if (status.locked) {
      msg.textContent =
        "LOCKED — Too many failed guesses. Cooldown: " + status.remainingSec + "s remaining.";
      msg.classList.add("is-locked");
      btn.disabled = true;
      if (!state.rateTimerId) {
        state.rateTimerId = setInterval(syncRateLimitUi, 1000);
      }
    } else {
      if (state.rateTimerId) {
        clearInterval(state.rateTimerId);
        state.rateTimerId = null;
      }
      msg.classList.remove("is-locked");
      btn.disabled = false;
      msg.textContent =
        "Rate-limit guard active · " +
        status.attemptsUsed +
        "/" +
        status.maxAttempts +
        " failed tries (5 triggers 30s lockout).";
    }
  }

  /* Ticket Form Type & Presets */
  function setTicketType(type) {
    state.ticketType = type;
    var isPrs = type === "PRS";
    byId("type-btn-prs").classList.toggle("is-active", isPrs);
    byId("type-btn-uts").classList.toggle("is-active", !isPrs);
    byId("prs-fields").classList.toggle("is-hidden", !isPrs);
    byId("uts-fields").classList.toggle("is-hidden", isPrs);
  }

  function applyPreset(name) {
    var today = Crypto.getTodayIsoDate();
    if (name === "darjeeling") {
      setTicketType("PRS");
      byId("prs-pnr").value = "245" + randomDigits(7);
      byId("prs-train").value = "12344";
      byId("prs-date").value = today;
      byId("prs-class").value = "SL";
      byId("prs-from").value = "NJP";
      byId("prs-to").value = "SDAH";
      byId("prs-coach").value = "S2";
      byId("prs-seat").value = "42";
      byId("prs-name").value = "Ananya Sen";
      byId("prs-age").value = "34";
      byId("prs-fare").value = "365";
      byId("prs-counter").value = "NJP-PRS04";
    } else if (name === "rajdhani") {
      setTicketType("PRS");
      byId("prs-pnr").value = "612" + randomDigits(7);
      byId("prs-train").value = "12302";
      byId("prs-date").value = today;
      byId("prs-class").value = "3A";
      byId("prs-from").value = "NDLS";
      byId("prs-to").value = "HWH";
      byId("prs-coach").value = "B4";
      byId("prs-seat").value = "18";
      byId("prs-name").value = "Rohan Mukherjee";
      byId("prs-age").value = "29";
      byId("prs-fare").value = "2185";
      byId("prs-counter").value = "NDLS-PRS09";
    } else if (name === "uts-sguj") {
      setTicketType("UTS");
      byId("uts-no").value = "UTS" + randomDigits(7);
      byId("uts-date").value = today;
      byId("uts-from").value = "SGUJ";
      byId("uts-to").value = "NJP";
      byId("uts-journey-type").value = "S";
      byId("uts-passengers").value = "1";
      byId("uts-fare").value = "15";
      byId("uts-counter").value = "SGUJ-UTS02";
    } else if (name === "uts-hwh") {
      setTicketType("UTS");
      byId("uts-no").value = "UTS" + randomDigits(7);
      byId("uts-date").value = today;
      byId("uts-from").value = "HWH";
      byId("uts-to").value = "BWN";
      byId("uts-journey-type").value = "R";
      byId("uts-passengers").value = "2";
      byId("uts-fare").value = "40";
      byId("uts-counter").value = "HWH-UTS11";
    }
    showToast("Preset loaded — tap Issue & Sign Ticket.");
  }

  function readFormTicket() {
    if (state.ticketType === "UTS") {
      var utsNo = byId("uts-no").value.trim().toUpperCase();
      var fromU = byId("uts-from").value.trim().toUpperCase();
      var toU = byId("uts-to").value.trim().toUpperCase();
      var fareU = Number(byId("uts-fare").value);
      if (!utsNo || !fromU || !toU || !(fareU > 0)) {
        throw new Error("Please complete UTS number, stations, and fare.");
      }
      var utsTicket = {
        type: "UTS",
        utsNo: utsNo,
        id: utsNo,
        date: byId("uts-date").value || Crypto.getTodayIsoDate(),
        from: fromU,
        to: toU,
        journeyType: byId("uts-journey-type").value,
        passengers: Math.max(1, Number(byId("uts-passengers").value) || 1),
        fare: Math.round(fareU),
        counterId: byId("uts-counter").value.trim().toUpperCase() || "SGUJ-UTS02",
        issuedAt: Crypto.getCurrentTimeStr()
      };
      var checkU = Security.validateTicketSchema(utsTicket);
      if (!checkU.ok) throw new Error(checkU.message);
      return utsTicket;
    }

    var pnr = byId("prs-pnr").value.trim();
    var trainNo = byId("prs-train").value.trim();
    var fromP = byId("prs-from").value.trim().toUpperCase();
    var toP = byId("prs-to").value.trim().toUpperCase();
    var coach = byId("prs-coach").value.trim().toUpperCase();
    var seat = byId("prs-seat").value.trim();
    var passengerName = byId("prs-name").value.trim();
    var fareP = Number(byId("prs-fare").value);

    if (!pnr || !trainNo || !fromP || !toP || !coach || !seat || !passengerName || !(fareP > 0)) {
      throw new Error("Please fill in all required PRS ticket fields.");
    }

    var prsTicket = {
      type: "PRS",
      pnr: pnr,
      id: pnr,
      trainNo: trainNo,
      date: byId("prs-date").value || Crypto.getTodayIsoDate(),
      from: fromP,
      to: toP,
      coach: coach,
      seat: seat,
      travelClass: byId("prs-class").value,
      passengerName: passengerName,
      age: Math.max(1, Number(byId("prs-age").value) || 18),
      fare: Math.round(fareP),
      counterId: byId("prs-counter").value.trim().toUpperCase() || "NJP-PRS04",
      issuedAt: Crypto.getCurrentTimeStr()
    };
    var checkP = Security.validateTicketSchema(prsTicket);
    if (!checkP.ok) throw new Error(checkP.message);
    return prsTicket;
  }

  function storeIssuedTicket(issued) {
    state.issuedById[issued.ticket.id] = issued;
    state.issuedByFallback[issued.fallbackCode] = issued;
    state.issuedList = state.issuedList.filter(function (item) {
      return item.ticket.id !== issued.ticket.id;
    });
    state.issuedList.unshift(issued);
    refreshTicketQueue();
    refreshKpis();
  }

  function refreshKpis() {
    byId("kpi-issued-count").textContent = String(state.issuedList.length);
    byId("kpi-cancelled-count").textContent = String(Object.keys(state.revocationMap).length);
  }

  function refreshTicketQueue() {
    var select = byId("tte-ticket-queue");
    var prevVal = select.value;
    clearNode(select);

    if (state.issuedList.length === 0) {
      var emptyOpt = document.createElement("option");
      emptyOpt.value = "";
      emptyOpt.textContent = "— No tickets issued yet —";
      select.appendChild(emptyOpt);
      return;
    }

    var placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = "— Select ticket (" + state.issuedList.length + ") —";
    select.appendChild(placeholder);

    var frag = document.createDocumentFragment();
    for (var i = 0; i < state.issuedList.length; i++) {
      var item = state.issuedList[i];
      var t = item.ticket;
      var cancelledTag = state.revocationMap[t.id] ? " [CANCELLED]" : "";
      var opt = document.createElement("option");
      opt.value = t.id;
      opt.textContent =
        t.type +
        " · " +
        t.id +
        " · " +
        t.from +
        "→" +
        t.to +
        (t.type === "PRS" ? " (" + t.coach + "-" + t.seat + ")" : " (₹" + t.fare + ")") +
        cancelledTag;
      frag.appendChild(opt);
    }
    select.appendChild(frag);
    if (prevVal && state.issuedById[prevVal]) {
      select.value = prevVal;
    }
  }

  function createMetaItem(k, v) {
    var wrap = el("div", "thermal-meta-item");
    wrap.appendChild(el("span", "thermal-meta-k", k));
    wrap.appendChild(el("span", "thermal-meta-v", v));
    return wrap;
  }

  function renderThermalPreview(issued) {
    var t = issued.ticket;
    var badge = byId("tkt-type-badge");
    badge.textContent = t.type === "PRS" ? "PRS · RESERVED" : "UTS · UNRESERVED";
    badge.classList.toggle("is-uts", t.type === "UTS");

    byId("tkt-id-label").textContent = t.type === "PRS" ? "PNR" : "UTS NO";
    byId("tkt-id-value").textContent = t.id;
    byId("tkt-route").textContent = t.from + " → " + t.to;

    var metaGrid = byId("tkt-meta-grid");
    clearNode(metaGrid);
    var frag = document.createDocumentFragment();
    if (t.type === "PRS") {
      frag.appendChild(createMetaItem("Train", t.trainNo));
      frag.appendChild(createMetaItem("Date", t.date));
      frag.appendChild(createMetaItem("Coach · Seat", t.coach + " - " + t.seat));
      frag.appendChild(createMetaItem("Class", t.travelClass));
      frag.appendChild(createMetaItem("Passenger", t.passengerName + " (" + t.age + ")"));
      frag.appendChild(createMetaItem("Issued", t.issuedAt));
    } else {
      frag.appendChild(createMetaItem("Type", t.journeyType === "R" ? "Return" : "Single"));
      frag.appendChild(createMetaItem("Date", t.date));
      frag.appendChild(createMetaItem("Passengers", t.passengers + " Adult(s)"));
      frag.appendChild(createMetaItem("Class", "GENERAL (II)"));
      frag.appendChild(createMetaItem("Issued", t.issuedAt));
      frag.appendChild(createMetaItem("Protection", "Micro-Dot Seal"));
    }
    metaGrid.appendChild(frag);

    byId("tkt-fare-value").textContent = "₹" + t.fare;
    byId("tkt-fallback-value").textContent = issued.fallbackFormatted;
    byId("tkt-footer-kid").textContent = "KID: " + issued.kid;
    byId("tkt-footer-ctr").textContent = "CTR: " + t.counterId;
    byId("tkt-footer-ver").textContent = issued.schemaVersion + " · PQ-Ready";
    byId("tkt-byte-len").textContent = String(issued.byteLength);
    byId("tkt-algo-short").textContent = Crypto.getPublicInfo().algorithm;
    byId("tkt-nonce-val").textContent = t.nonce || "—";
    byId("tkt-tech-meta").textContent = issued.byteLength + " B · " + issued.signMs.toFixed(1) + " ms sign";
    byId("tkt-payload-readonly").value = issued.compactToken;

    var qrStart = performance.now();
    var qrMeta = QR.renderQRToCanvas(byId("ticket-qr-canvas"), issued.compactToken, {
      size: 204,
      microBorder: true,
      degraded: false
    });
    var qrMs = performance.now() - qrStart;
    var combinedMs = issued.signMs + qrMs;

    byId("tkt-qr-caption").textContent =
      "QR V" + qrMeta.version + "-H (30% ECC) · Micro-Dot Border";

    var latencyBadge = byId("latency-badge");
    latencyBadge.textContent = "Signed in " + issued.signMs.toFixed(2) + " ms";
    latencyBadge.classList.remove("is-hidden");
    byId("kpi-last-latency").textContent = combinedMs.toFixed(0) + " ms";

    var isCancelled = Boolean(state.revocationMap[t.id]);
    byId("tkt-cancelled-stamp").classList.toggle("is-hidden", !isCancelled);

    byId("btn-send-to-tte").disabled = false;
    byId("btn-download-png").disabled = false;
    byId("btn-cancel-ticket").disabled = isCancelled;
    byId("btn-print-preview").disabled = false;
  }

  async function issueTicketFromForm(event, silent) {
    if (event) event.preventDefault();
    try {
      var ticketData = readFormTicket();
      var issued = await Crypto.signTicket(ticketData);
      state.currentIssued = issued;
      storeIssuedTicket(issued);
      renderThermalPreview(issued);
      await logWorm(
        "ISSUE",
        issued.ticket.id,
        "SIGNED",
        issued.ticket.from + "->" + issued.ticket.to + " nonce=" + issued.ticket.nonce
      );
      if (!silent) {
        showToast("Ticket " + issued.ticket.id + " signed and ready!");
      }
    } catch (err) {
      await logWorm("ISSUE_BLOCKED", "FORM", "REJECTED", err.message || "Validation failed");
      showToast(err.message || "Unable to issue ticket.", "error");
    }
  }

  async function cancelTicketById(id, reason) {
    var issued = state.issuedById[id];
    if (!issued) return;
    state.revocationMap[id] = {
      id: id,
      type: issued.ticket.type,
      route: issued.ticket.from + "→" + issued.ticket.to,
      cancelledAt: Crypto.getCurrentTimeStr(),
      reason: reason || "Passenger counter cancellation / refund"
    };
    await reSignRevocationList();
    refreshTicketQueue();
    refreshKpis();
    await logWorm("REVOKE", id, "CANCELLED", reason || "Added to signed revocation list");
    if (state.currentIssued && state.currentIssued.ticket.id === id) {
      renderThermalPreview(state.currentIssued);
    }
  }

  function downloadCurrentTicketPng() {
    if (!state.currentIssued) return;
    var canvas = QR.renderThermalTicketCanvas(state.currentIssued, { degraded: false });
    canvas.toBlob(function (blob) {
      if (!blob) return;
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = "RailShield-" + state.currentIssued.ticket.id + ".png";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function () {
        URL.revokeObjectURL(url);
      }, 2000);
      showToast("Saved PNG ticket image.");
    }, "image/png");
  }

  /* Technical Proof & WORM Audit Drawer */
  function refreshSyncDrawer() {
    var info = Crypto.getPublicInfo();
    byId("sync-algo-pill").textContent = info.algorithmLabel;
    byId("sync-pubkey-meta").textContent =
      "Pinned KID: " + info.kid + "  |  FP: " + info.publicKeyFingerprint + "  |  " + info.pqRoadmap;
    byId("sync-pubkey-box").value = info.publicKeyB64u;

    if (state.lastProof) {
      byId("last-proof-latency").textContent =
        state.lastProof.verifyMs.toFixed(2) + " ms · " + state.lastProof.source;
      byId("last-proof-meta").textContent =
        "Ticket: " + state.lastProof.ticketId +
        "  |  KID: " + state.lastProof.kid +
        "  |  Fallback: " + state.lastProof.fallbackFormatted +
        "  |  0 bytes uploaded";
    }

    var revEntries = getRevocationEntries();
    var revKb = (new TextEncoder().encode(JSON.stringify(revEntries)).length / 1024).toFixed(2);
    byId("sync-revocation-size").textContent =
      revEntries.length + " entries · " + revKb + " KB / 50 KB";

    var revSigEl = byId("sync-revocation-sig-status");
    if (state.revocationSignedBundle) {
      revSigEl.textContent =
        "HSM Signature: SIGNED (" +
        state.revocationSignedBundle.kid +
        " · " +
        state.revocationSignedBundle.sigB64u.slice(0, 14) +
        "… · " +
        state.revocationSignedBundle.signedAt +
        ")";
    }

    var revList = byId("sync-revocation-list");
    clearNode(revList);
    if (revEntries.length === 0) {
      revList.appendChild(el("li", "mini-empty", "No cancelled tickets."));
    } else {
      var revFrag = document.createDocumentFragment();
      for (var i = 0; i < revEntries.length; i++) {
        var entry = revEntries[i];
        var li = el("li");
        li.appendChild(el("strong", "mono", entry.id + " (" + entry.route + ")"));
        li.appendChild(el("span", "", "Revoked " + entry.cancelledAt));
        revFrag.appendChild(li);
      }
      revList.appendChild(revFrag);
    }

    var auditList = byId("sync-audit-list");
    clearNode(auditList);
    if (state.wormLedger.length === 0) {
      auditList.appendChild(el("li", "mini-empty", "Ledger at genesis (0 blocks)."));
    } else {
      var logFrag = document.createDocumentFragment();
      for (var j = state.wormLedger.length - 1; j >= 0; j--) {
        var block = state.wormLedger[j];
        var logLi = el("li");
        logLi.appendChild(
          el(
            "strong",
            "mono",
            "#" + block.index + " " + block.eventType + " · " + block.subject + " [" + block.outcome + "]"
          )
        );
        logLi.appendChild(el("span", "mono", block.entryHash.slice(0, 10) + "…"));
        logFrag.appendChild(logLi);
      }
      auditList.appendChild(logFrag);
    }

    byId("sync-summary-meta").textContent =
      "Revocation: " + revKb + " KB · Blocks: " + state.wormLedger.length;
  }

  function renderWormStatus(targetEl, res) {
    targetEl.classList.remove("is-hidden");
    targetEl.classList.toggle("is-tampered", !res.valid);
    targetEl.textContent =
      (res.valid ? "INTEGRITY OK: " : "TAMPER ALERT: ") +
      res.message +
      " (" +
      res.verifyMs.toFixed(2) +
      " ms" +
      (res.valid && res.headHash ? ", head " + res.headHash.slice(0, 12) + "…" : "") +
      ")";
  }

  async function verifyAuditChainBothViews() {
    var res = await Security.verifyWormChain(state.wormLedger);
    renderWormStatus(byId("worm-status-box"), res);
    renderWormStatus(byId("cyber-worm-status"), res);
    return res;
  }

  /* Core Verification Engine */
  function getDutyContext() {
    return {
      trainNo: byId("tte-train").value.trim() || "12344",
      date: byId("tte-date").value || Crypto.getTodayIsoDate(),
      coach: byId("tte-coach").value.trim().toUpperCase() || "S2"
    };
  }

  async function runVerification(tokenString, opts) {
    var options = opts || {};
    var duty = options.duty || getDutyContext();
    var res = await Crypto.verifyToken(tokenString);
    var nowTime = Crypto.getCurrentTimeStr();

    var verdict = {
      statusClass: "verdict-tampered",
      bigWord: "FAKE",
      bigSub: "Counterfeit / Tampered Ticket",
      actionNote: "Do not accept this printout. Verification failed.",
      verifyMs: res.verifyMs,
      reason: res.reason,
      ticket: res.ticket || null,
      kid: res.kid || "UNKNOWN",
      fallbackFormatted: res.fallbackFormatted || "—",
      source: options.source || "QR Payload",
      rpfAlert: ""
    };

    if (!res.valid) {
      if (res.blockedByGuard) {
        verdict.bigWord = "BLOCKED";
        verdict.bigSub = "Rejected by Security Guard (" + res.reason + ")";
        verdict.actionNote = res.message;
      } else if (res.blockedByPinning) {
        verdict.bigWord = "FAKE";
        verdict.bigSub = "Untrusted / Spoofed Signing Key (" + res.kid + ")";
        verdict.actionNote = res.message;
      }
      state.lastProof = {
        ticketId: res.ticket ? res.ticket.id : "BLOCKED",
        verdictLabel: verdict.bigWord,
        coach: duty.coach,
        verifyMs: res.verifyMs,
        kid: verdict.kid,
        fallbackFormatted: verdict.fallbackFormatted,
        source: verdict.source
      };
      await logWorm("SCAN", state.lastProof.ticketId, verdict.bigWord, res.reason + " (" + duty.coach + ")");
      return verdict;
    }

    var t = res.ticket;

    // Anti-Replay & Clock-Skew Window check
    var replayCheck = Security.checkTimestampAndNonce(t, {
      enforceNonceReplay: options.enforceNonceReplay === true
    });
    if (!replayCheck.ok) {
      verdict.statusClass = "verdict-tampered";
      verdict.bigWord = "BLOCKED";
      verdict.bigSub = replayCheck.code;
      verdict.reason = replayCheck.code;
      verdict.actionNote = replayCheck.message;
      state.lastProof = {
        ticketId: t.id,
        verdictLabel: "BLOCKED",
        coach: duty.coach,
        verifyMs: res.verifyMs,
        kid: verdict.kid,
        fallbackFormatted: verdict.fallbackFormatted,
        source: verdict.source
      };
      await logWorm("REPLAY_GUARD", t.id, "BLOCKED", replayCheck.code + " nonce=" + (t.nonce || "none"));
      return verdict;
    }

    // 1. Offline Signed Revocation List integrity check + lookup
    if (state.revocationSignedBundle) {
      var revCheck = await Crypto.verifyRevocationList(
        getRevocationEntries(),
        state.revocationSignedBundle.sigB64u,
        state.revocationSignedBundle.kid
      );
      if (!revCheck.valid) {
        verdict.statusClass = "verdict-tampered";
        verdict.bigWord = "ALERT";
        verdict.bigSub = "Revocation List Integrity Failed";
        verdict.actionNote = revCheck.message;
        await logWorm("REV_CHECK", t.id, "TAMPERED", revCheck.message);
        return verdict;
      }
    }

    if (state.revocationMap[t.id]) {
      var rev = state.revocationMap[t.id];
      verdict.statusClass = "verdict-cancelled";
      verdict.bigWord = "CANCELLED";
      verdict.bigSub = "Refunded at " + rev.cancelledAt;
      verdict.actionNote = "Old printout of a cancelled ticket. Charge applicable fare.";
      state.lastProof = {
        ticketId: t.id,
        verdictLabel: "CANCELLED",
        coach: duty.coach,
        verifyMs: res.verifyMs,
        kid: verdict.kid,
        fallbackFormatted: verdict.fallbackFormatted,
        source: verdict.source
      };
      await logWorm("SCAN", t.id, "CANCELLED", "Matched signed revocation list");
      return verdict;
    }

    // 2. Duplicate / Twin Photocopy Check
    var prior = state.scanLocks[t.id];
    if (prior && !options.ignoreLock) {
      verdict.statusClass = "verdict-duplicate";
      verdict.bigWord = "DUPLICATE";
      verdict.bigSub = "Already scanned in Coach " + prior.coach + " at " + prior.time;

      if (t.type === "PRS") {
        verdict.actionNote =
          "Reserved conflict: Verify Govt Photo ID for " +
          t.passengerName +
          " (assigned " +
          t.coach +
          "-" +
          t.seat +
          "). Protect the genuine passenger.";
      } else {
        verdict.actionNote =
          "Unreserved twin copy: Run 2-second thermal nail-scratch & watermark check.";
        verdict.rpfAlert =
          "SIMULATED RPF & NEXT-STATION EXIT-GATE ALERT · " +
          t.id +
          " flagged across Coach " +
          prior.coach +
          " & Coach " +
          duty.coach +
          ".";
      }
      state.lastProof = {
        ticketId: t.id,
        verdictLabel: "DUPLICATE",
        coach: duty.coach,
        verifyMs: res.verifyMs,
        kid: verdict.kid,
        fallbackFormatted: verdict.fallbackFormatted,
        source: verdict.source
      };
      await logWorm("SCAN", t.id, "DUPLICATE", "Prior " + prior.coach + " vs " + duty.coach);
      return verdict;
    }

    // 3. Duty Context Mismatch
    var mismatches = [];
    if (t.date !== duty.date) {
      mismatches.push("Date " + t.date + " ≠ " + duty.date);
    }
    if (t.type === "PRS" && t.trainNo !== duty.trainNo) {
      mismatches.push("Train " + t.trainNo + " ≠ " + duty.trainNo);
    }
    if (t.type === "PRS" && t.coach !== duty.coach) {
      mismatches.push("Coach " + t.coach + " ≠ " + duty.coach);
    }

    if (!options.skipLock && !state.scanLocks[t.id]) {
      state.scanLocks[t.id] = {
        coach: duty.coach,
        trainNo: duty.trainNo,
        date: duty.date,
        time: nowTime
      };
      Security.markNonceSeen(t.nonce);
    }

    if (mismatches.length > 0) {
      verdict.statusClass = "verdict-mismatch";
      verdict.bigWord = "MISMATCH";
      verdict.bigSub = mismatches.join(" · ");
      verdict.actionNote =
        t.date !== duty.date || (t.type === "PRS" && t.trainNo !== duty.trainNo)
          ? "Wrong train or expired date. Reject boarding."
          : "Valid ticket. Direct passenger to Coach " + t.coach + " · Seat " + t.seat + " (verify Govt ID).";
      state.lastProof = {
        ticketId: t.id,
        verdictLabel: "MISMATCH",
        coach: duty.coach,
        verifyMs: res.verifyMs,
        kid: verdict.kid,
        fallbackFormatted: verdict.fallbackFormatted,
        source: verdict.source
      };
      await logWorm("SCAN", t.id, "MISMATCH", mismatches.join("; "));
      return verdict;
    }

    // 4. All checks passed -> GREEN VALID
    verdict.statusClass = "verdict-authentic";
    verdict.bigWord = "VALID";
    verdict.bigSub =
      options.source === "Fallback Code"
        ? "Verified via 8-Digit Backup Code"
        : "Genuine Ticket · Locked to Coach " + duty.coach;
    verdict.actionNote = "Match these 4 details against the printed paper.";
    state.lastProof = {
      ticketId: t.id,
      verdictLabel: "VALID",
      coach: duty.coach,
      verifyMs: res.verifyMs,
      kid: verdict.kid,
      fallbackFormatted: verdict.fallbackFormatted,
      source: verdict.source
    };
    await logWorm("SCAN", t.id, "VALID", "Locked Coach " + duty.coach + " nonce=" + (t.nonce || "—"));
    return verdict;
  }

  /* Arm's-Length Verdict Card: Huge Banner + ONLY 4 Big Bold Lines */
  function buildVerdictNode(v) {
    var card = el("div", "verdict-card " + v.statusClass);

    var banner = el("div", "verdict-banner");
    banner.appendChild(el("span", "verdict-big-word", v.bigWord));
    banner.appendChild(el("span", "verdict-big-sub", v.bigSub));
    card.appendChild(banner);

    var body = el("div", "verdict-body");

    if (v.ticket) {
      var t = v.ticket;
      var lines = el("div", "truth-four-lines");

      var addLine = function (label, val, extraClass) {
        var row = el("div", "truth-line");
        row.appendChild(el("span", "truth-line-label", label));
        row.appendChild(el("span", "truth-line-value" + (extraClass ? " " + extraClass : ""), val));
        lines.appendChild(row);
      };

      var passengerVal =
        t.type === "PRS"
          ? t.passengerName + " (" + t.age + ")"
          : t.passengers + " Adult(s) · " + (t.journeyType === "R" ? "Return" : "Single");
      var coachSeatVal =
        t.type === "PRS" ? t.coach + " - " + t.seat + " (" + t.travelClass + ")" : "GENERAL (II)";

      addLine("Passenger", passengerVal);
      addLine("Route", t.from + " → " + t.to, "is-route");
      addLine("Coach · Seat", coachSeatVal);
      addLine("Fare", "₹" + t.fare);

      body.appendChild(lines);
    }

    if (v.actionNote) {
      body.appendChild(el("p", "verdict-action-note", v.actionNote));
    }

    if (v.rpfAlert) {
      body.appendChild(el("div", "rpf-alert-banner", v.rpfAlert));
    }

    card.appendChild(body);
    return card;
  }

  function renderVerifierVerdict(verdict) {
    var host = byId("verdict-card");
    host.className = "verdict-card-host";
    clearNode(host);
    host.appendChild(buildVerdictNode(verdict));
  }

  /* Camera & Image QR Scan */
  function updateBarcodeSupportMessage() {
    var msg = byId("barcode-support-msg");
    if ("BarcodeDetector" in window) {
      msg.textContent = "Camera QR scan is ready on this device.";
    } else {
      msg.textContent = "Live camera QR needs Chrome/Edge BarcodeDetector. Pick a ticket or enter the 8-digit code below.";
      byId("btn-start-camera").disabled = true;
    }
  }

  function stopCameraScan() {
    if (state.cameraRafId) {
      cancelAnimationFrame(state.cameraRafId);
      state.cameraRafId = null;
    }
    if (state.cameraStream) {
      var tracks = state.cameraStream.getTracks();
      for (var i = 0; i < tracks.length; i++) {
        tracks[i].stop();
      }
      state.cameraStream = null;
    }
    var video = byId("camera-preview");
    video.classList.add("is-hidden");
    video.srcObject = null;
    byId("btn-stop-camera").classList.add("is-hidden");
    byId("btn-start-camera").classList.remove("is-hidden");
  }

  async function startCameraScan() {
    if (!("BarcodeDetector" in window) || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      showToast("Camera QR unavailable in this browser. Pick a ticket below.", "warning");
      return;
    }
    try {
      var stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" }
      });
      state.cameraStream = stream;
      var video = byId("camera-preview");
      video.srcObject = stream;
      await video.play();
      video.classList.remove("is-hidden");
      byId("btn-start-camera").classList.add("is-hidden");
      byId("btn-stop-camera").classList.remove("is-hidden");

      var detector = new window.BarcodeDetector({ formats: ["qr_code"] });
      var scanFrame = async function () {
        if (!state.cameraStream) return;
        try {
          var codes = await detector.detect(video);
          if (codes && codes.length > 0 && codes[0].rawValue) {
            var val = codes[0].rawValue;
            byId("tte-payload-input").value = val;
            stopCameraScan();
            var v = await runVerification(val, { source: "Camera QR" });
            renderVerifierVerdict(v);
            return;
          }
        } catch (_frameErr) {
          // Continue scanning
        }
        state.cameraRafId = requestAnimationFrame(scanFrame);
      };
      state.cameraRafId = requestAnimationFrame(scanFrame);
    } catch (err) {
      showToast("Camera unavailable: " + (err.message || "permission denied"), "warning");
    }
  }

  async function handleQrImageUpload(event) {
    var file = event.target.files && event.target.files[0];
    if (!file) return;
    if (!("BarcodeDetector" in window)) {
      showToast("Image QR decoding requires browser BarcodeDetector support.", "warning");
      event.target.value = "";
      return;
    }
    try {
      var bitmap = await createImageBitmap(file);
      var detector = new window.BarcodeDetector({ formats: ["qr_code"] });
      var codes = await detector.detect(bitmap);
      if (!codes || codes.length === 0) {
        showToast("No QR code found in image.", "warning");
      } else {
        var val = codes[0].rawValue;
        byId("tte-payload-input").value = val;
        var v = await runVerification(val, { source: "Image QR" });
        renderVerifierVerdict(v);
      }
    } catch (err) {
      showToast("Could not decode image: " + (err.message || "error"), "error");
    }
    event.target.value = "";
  }

  async function verifyByFallbackCode() {
    var limit = Security.getRateLimitStatus();
    if (limit.locked) {
      syncRateLimitUi();
      showToast("Rate-limit lockout active (" + limit.remainingSec + "s left).", "error");
      return;
    }

    var raw = byId("tte-fallback-input").value.replace(/\D/g, "");
    if (raw.length !== 8) {
      showToast("Enter all 8 digits of the backup code.", "warning");
      return;
    }

    var matched = state.issuedByFallback[raw];
    if (!matched) {
      var afterFail = Security.recordFallbackFailure();
      syncRateLimitUi();
      await logWorm(
        "FALLBACK_FAIL",
        Crypto.formatFallbackCode(raw),
        afterFail.locked ? "LOCKED_OUT" : "REJECTED",
        "Attempts " + afterFail.attemptsUsed + "/" + afterFail.maxAttempts
      );
      var notFound = {
        statusClass: "verdict-tampered",
        bigWord: afterFail.locked ? "LOCKED" : "FAKE",
        bigSub: afterFail.locked
          ? "Rate-Limit Lockout (" + afterFail.remainingSec + "s cooldown)"
          : "Backup Code Not Found (" + afterFail.attemptsUsed + "/" + afterFail.maxAttempts + ")",
        actionNote: afterFail.locked
          ? "Too many invalid fallback attempts. Input locked temporarily."
          : "No signed ticket matches " + Crypto.formatFallbackCode(raw) + ".",
        verifyMs: 0.4,
        ticket: null,
        kid: Crypto.getPublicInfo().kid,
        fallbackFormatted: Crypto.formatFallbackCode(raw),
        source: "Fallback Code",
        rpfAlert: ""
      };
      renderVerifierVerdict(notFound);
      return;
    }

    Security.recordFallbackSuccess();
    syncRateLimitUi();
    byId("tte-payload-input").value = matched.compactToken;
    var v = await runVerification(matched.compactToken, { source: "Fallback Code" });
    renderVerifierVerdict(v);
  }

  /* Ticket Fraud Simulator (6) */
  function showSimResult(title, explain, verdict, visualCfg) {
    var panel = byId("sim-result-panel");
    panel.classList.remove("is-hidden");
    byId("sim-result-title").textContent = title;
    byId("sim-result-explain").textContent = explain;

    var compare = byId("sim-visual-compare");
    if (visualCfg) {
      compare.classList.remove("is-hidden");
      byId("sim-visual-label-left").textContent = visualCfg.leftLabel;
      byId("sim-visual-label-right").textContent = visualCfg.rightLabel;
      QR.renderQRToCanvas(byId("sim-qr-left"), visualCfg.token, {
        size: 160,
        microBorder: true,
        degraded: false
      });
      QR.renderQRToCanvas(byId("sim-qr-right"), visualCfg.token, {
        size: 160,
        microBorder: true,
        degraded: visualCfg.degraded === true,
        simulateTear: visualCfg.simulateTear === true
      });
    } else {
      compare.classList.add("is-hidden");
    }

    var host = byId("sim-verdict-host");
    clearNode(host);
    host.appendChild(buildVerdictNode(verdict));
    renderVerifierVerdict(verdict);
    panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  async function runSimulatorScenario(scenario) {
    var today = Crypto.getTodayIsoDate();

    if (scenario === "tamper") {
      var utsTicket = await Crypto.signTicket({
        type: "UTS",
        utsNo: "UTS" + randomDigits(7),
        date: today,
        from: "SGUJ",
        to: "NJP",
        journeyType: "S",
        passengers: 1,
        fare: 15,
        counterId: "SGUJ-UTS02",
        issuedAt: Crypto.getCurrentTimeStr()
      });
      storeIssuedTicket(utsTicket);
      var tampered = Crypto.tamperPayload(utsTicket.compactToken, function (t) {
        t.fare = 1500;
        t.to = "NDLS";
      });
      state.lastSimToken = tampered;
      byId("tte-payload-input").value = tampered;
      var v1 = await runVerification(tampered, {
        source: "Tamper Demo",
        duty: { trainNo: "12344", date: today, coach: "GEN" }
      });
      showSimResult(
        "Blade / Photoshop Edit Caught",
        "Genuine ticket was SGUJ → NJP (₹15). Attacker changed destination to NDLS & fare to ₹1500. Offline signature check rejected it immediately.",
        v1
      );
      return;
    }

    if (scenario === "cancel") {
      var prsCancel = await Crypto.signTicket({
        type: "PRS",
        pnr: "489" + randomDigits(7),
        trainNo: "12344",
        date: today,
        from: "NJP",
        to: "SDAH",
        coach: "S3",
        seat: "27",
        travelClass: "SL",
        passengerName: "Vikram Roy",
        age: 41,
        fare: 365,
        counterId: "NJP-PRS02",
        issuedAt: Crypto.getCurrentTimeStr()
      });
      storeIssuedTicket(prsCancel);
      await cancelTicketById(prsCancel.ticket.id, "Cancel-After-Print Scam Demo");
      state.lastSimToken = prsCancel.compactToken;
      byId("tte-payload-input").value = prsCancel.compactToken;
      var v2 = await runVerification(prsCancel.compactToken, {
        source: "Revocation Demo",
        duty: { trainNo: "12344", date: today, coach: "S3" }
      });
      showSimResult(
        "Cancel-After-Print Scam Blocked",
        "Ticket " + prsCancel.ticket.id + " was cancelled and added to the HSM-signed offline list. Scanning the old paper triggers a RED CANCELLED alert.",
        v2
      );
      return;
    }

    if (scenario === "twin-prs") {
      var prsTwin = await Crypto.signTicket({
        type: "PRS",
        pnr: "731" + randomDigits(7),
        trainNo: "12344",
        date: today,
        from: "NJP",
        to: "SDAH",
        coach: "S2",
        seat: "42",
        travelClass: "SL",
        passengerName: "Ananya Sen",
        age: 34,
        fare: 365,
        counterId: "NJP-PRS04",
        issuedAt: Crypto.getCurrentTimeStr()
      });
      storeIssuedTicket(prsTwin);
      await runVerification(prsTwin.compactToken, {
        source: "First Scan (S6)",
        duty: { trainNo: "12344", date: today, coach: "S6" }
      });
      state.lastSimToken = prsTwin.compactToken;
      byId("tte-payload-input").value = prsTwin.compactToken;
      byId("tte-train").value = "12344";
      byId("tte-coach").value = "S2";
      var v3 = await runVerification(prsTwin.compactToken, {
        source: "Second Scan (S2)",
        duty: { trainNo: "12344", date: today, coach: "S2" }
      });
      showSimResult(
        "Twin Copy: Coach S6 vs S2",
        "Photocopy scanned first in Coach S6. Real passenger scanned later in S2 (Seat 42) gets Govt ID verification to protect their berth.",
        v3,
        {
          leftLabel: "Original (Coach S2)",
          rightLabel: "Photocopy Moiré (Coach S6)",
          token: prsTwin.compactToken,
          degraded: true
        }
      );
      return;
    }

    if (scenario === "twin-uts") {
      var utsTwin = await Crypto.signTicket({
        type: "UTS",
        utsNo: "UTS" + randomDigits(7),
        date: today,
        from: "SGUJ",
        to: "NJP",
        journeyType: "S",
        passengers: 1,
        fare: 15,
        counterId: "SGUJ-UTS02",
        issuedAt: Crypto.getCurrentTimeStr()
      });
      storeIssuedTicket(utsTwin);
      await runVerification(utsTwin.compactToken, {
        source: "Front Coach D1",
        duty: { trainNo: "12344", date: today, coach: "D1" }
      });
      state.lastSimToken = utsTwin.compactToken;
      byId("tte-payload-input").value = utsTwin.compactToken;
      byId("tte-coach").value = "D8";
      var v4 = await runVerification(utsTwin.compactToken, {
        source: "Last Coach D8",
        duty: { trainNo: "12344", date: today, coach: "D8" }
      });
      showSimResult(
        "Twin Copy: Unreserved UTS Alert",
        "Duplicate ticket caught between Front Coach D1 and Last Coach D8. Prompts 2-second nail-scratch check and simulates RPF / Exit-Gate alert.",
        v4,
        {
          leftLabel: "Original Micro-Dot QR",
          rightLabel: "Photocopy (Moiré Blur)",
          token: utsTwin.compactToken,
          degraded: true
        }
      );
      return;
    }

    if (scenario === "expired") {
      var yesterday = getOffsetIsoDate(-1);
      var oldTicket = await Crypto.signTicket({
        type: "PRS",
        pnr: "554" + randomDigits(7),
        trainNo: "12302",
        date: yesterday,
        from: "NDLS",
        to: "HWH",
        coach: "B4",
        seat: "18",
        travelClass: "3A",
        passengerName: "Rohan Mukherjee",
        age: 29,
        fare: 2185,
        counterId: "NDLS-PRS09",
        issuedAt: "16:20:08"
      });
      storeIssuedTicket(oldTicket);
      state.lastSimToken = oldTicket.compactToken;
      byId("tte-payload-input").value = oldTicket.compactToken;
      byId("tte-train").value = "12344";
      byId("tte-date").value = today;
      byId("tte-coach").value = "S2";
      var v5 = await runVerification(oldTicket.compactToken, {
        source: "Duty Check",
        duty: { trainNo: "12344", date: today, coach: "S2" }
      });
      showSimResult(
        "Wrong Train / Expired Date",
        "Genuine ticket from yesterday (Train 12302) scanned on today's Train 12344. Auto-flagged as MISMATCH.",
        v5
      );
      return;
    }

    if (scenario === "torn") {
      var tornTicket = await Crypto.signTicket({
        type: "PRS",
        pnr: "908" + randomDigits(7),
        trainNo: "12344",
        date: today,
        from: "NJP",
        to: "SDAH",
        coach: "S2",
        seat: "42",
        travelClass: "SL",
        passengerName: "Priya Das",
        age: 27,
        fare: 365,
        counterId: "NJP-PRS04",
        issuedAt: Crypto.getCurrentTimeStr()
      });
      storeIssuedTicket(tornTicket);
      state.lastSimToken = tornTicket.compactToken;
      byId("tte-payload-input").value = tornTicket.compactToken;
      byId("tte-fallback-input").value = tornTicket.fallbackFormatted;
      byId("tte-train").value = "12344";
      byId("tte-date").value = today;
      byId("tte-coach").value = "S2";
      var v6 = await runVerification(tornTicket.compactToken, {
        source: "Fallback Code",
        duty: { trainNo: "12344", date: today, coach: "S2" }
      });
      showSimResult(
        "Torn QR Recovered Offline",
        "Recovered cleanly via the 8-digit backup code (" + tornTicket.fallbackFormatted + ") even when the printed QR corner is damaged.",
        v6,
        {
          leftLabel: "Original QR (EC Level H)",
          rightLabel: "Damaged / Torn QR",
          token: tornTicket.compactToken,
          simulateTear: true
        }
      );
    }
  }

  /* Cyber-Attack Defense Simulator (6) */
  function renderCyberResult(title, pillText, ruleTag, explain, metaPairs, isAlert) {
    var panel = byId("cyber-result-panel");
    panel.classList.remove("is-hidden");
    byId("cyber-result-title").textContent = title;

    var host = byId("cyber-verdict-host");
    clearNode(host);

    var card = el("div", "cyber-card" + (isAlert ? " is-alert" : ""));
    var row = el("div", "cyber-badge-row");
    row.appendChild(el("span", "cyber-pill", pillText));
    row.appendChild(el("span", "cyber-rule-tag mono", ruleTag));
    card.appendChild(row);
    card.appendChild(el("p", "cyber-explain", explain));

    var grid = el("div", "cyber-meta-grid");
    for (var i = 0; i < metaPairs.length; i++) {
      var item = el("div", "cyber-meta-item");
      item.appendChild(el("span", "cyber-meta-label", metaPairs[i][0]));
      item.appendChild(el("span", "cyber-meta-val mono", metaPairs[i][1]));
      grid.appendChild(item);
    }
    card.appendChild(grid);
    host.appendChild(card);

    panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  async function runCyberScenario(scenario) {
    var today = Crypto.getTodayIsoDate();

    if (scenario === "xss") {
      var lt = String.fromCharCode(60);
      var gt = String.fromCharCode(62);
      var xssVector = lt + "script" + gt + "alert('hacked')" + lt + "/script" + gt;
      var maliciousInput = "RS1|" + Crypto.getPublicInfo().kid + "|" + xssVector + "|AAAA";
      var res = await Crypto.verifyToken(maliciousInput);
      var entry = await logWorm("CYBER_XSS", "PAYLOAD", "BLOCKED", res.reason);
      byId("cyber-worm-status").classList.add("is-hidden");
      renderCyberResult(
        "Cyber 1: XSS / Script Injection Blocked",
        "ATTACK BLOCKED",
        res.reason,
        "Strict input sanitizer rejected the injected script tag BEFORE any Base64 decoding, cryptography, or DOM update. Combined with CSP script-src 'self' and safe DOM APIs only, 0 scripts executed.",
        [
          ["Injected Vector", xssVector],
          ["Defense Layer", "Schema Sanitizer + CSP + Safe DOM"],
          ["Latency", res.verifyMs.toFixed(2) + " ms"],
          ["WORM Block", "#" + entry.index + " · " + entry.entryHash.slice(0, 14) + "…"]
        ],
        true
      );
      return;
    }

    if (scenario === "rogue-key") {
      var rogueSigned = await Crypto.signWithRogueKey(
        {
          type: "PRS",
          pnr: "999" + randomDigits(7),
          trainNo: "12344",
          date: today,
          from: "NJP",
          to: "SDAH",
          coach: "S2",
          seat: "42",
          travelClass: "SL",
          passengerName: "Rogue Attacker",
          age: 30,
          fare: 365,
          counterId: "FAKE-CTR01",
          issuedAt: Crypto.getCurrentTimeStr()
        },
        "IR-ROGUE-FAKE-K9"
      );
      var verifyRogue = await Crypto.verifyToken(rogueSigned.compactToken);
      var entry2 = await logWorm(
        "CYBER_KEY_SPOOF",
        rogueSigned.kid,
        "REJECTED",
        "Unpinned rogue FP=" + rogueSigned.rogueFingerprint
      );
      byId("cyber-worm-status").classList.add("is-hidden");
      renderCyberResult(
        "Cyber 2: Fake / Spoofed HSM Key Rejected",
        "KEY PINNING BLOCK",
        verifyRogue.reason,
        "Attacker generated a brand-new real cryptographic keypair and signed a forged ticket. RailShield immediately rejected it because Key ID '" +
          rogueSigned.kid +
          "' is NOT in the pinned CRIS HSM Public Key allow-list.",
        [
          ["Rogue KID / FP", rogueSigned.kid + " · " + rogueSigned.rogueFingerprint],
          ["Pinned KID / FP", Crypto.getPublicInfo().kid + " · " + Crypto.getPublicInfo().publicKeyFingerprint],
          ["Latency", verifyRogue.verifyMs.toFixed(2) + " ms"],
          ["WORM Block", "#" + entry2.index + " · " + entry2.entryHash.slice(0, 14) + "…"]
        ],
        true
      );
      return;
    }

    if (scenario === "rev-tamper") {
      var entries = getRevocationEntries();
      if (entries.length === 0) {
        var sample = await Crypto.signTicket({
          type: "PRS",
          pnr: "412" + randomDigits(7),
          trainNo: "12344",
          date: today,
          from: "NJP",
          to: "SDAH",
          coach: "S4",
          seat: "12",
          travelClass: "SL",
          passengerName: "Demo Passenger",
          age: 38,
          fare: 365,
          counterId: "NJP-PRS04",
          issuedAt: Crypto.getCurrentTimeStr()
        });
        storeIssuedTicket(sample);
        await cancelTicketById(sample.ticket.id, "Seeded for MITM Tamper Demo");
        entries = getRevocationEntries();
      }
      var genuineSig = state.revocationSignedBundle.sigB64u;
      var genuineKid = state.revocationSignedBundle.kid;
      var removed = entries[0].id;
      var tamperedEntries = entries.slice(1);
      var check = await Crypto.verifyRevocationList(tamperedEntries, genuineSig, genuineKid);
      var entry3 = await logWorm("CYBER_MITM_REV", removed, "TAMPER_DETECTED", check.reason);
      byId("cyber-worm-status").classList.add("is-hidden");
      renderCyberResult(
        "Cyber 3: Revocation List Tampering Caught (MITM)",
        "MITM DETECTED",
        check.reason,
        "Attacker attempted to delete cancelled ticket " +
          removed +
          " from the TTE's offline revocation list. Because the entire list is signed by the CRIS HSM private key, signature verification failed immediately.",
        [
          ["Deleted Entry", removed],
          ["Original / Tampered", entries.length + " → " + tamperedEntries.length + " entries"],
          ["Latency", check.verifyMs.toFixed(2) + " ms"],
          ["WORM Block", "#" + entry3.index + " · " + entry3.entryHash.slice(0, 14) + "…"]
        ],
        true
      );
      return;
    }

    if (scenario === "bruteforce") {
      Security.resetRateLimit();
      var logSummary = [];
      var lastStatus = null;
      for (var attempt = 1; attempt <= 6; attempt++) {
        var st = Security.getRateLimitStatus();
        if (st.locked) {
          logSummary.push("#" + attempt + ": LOCKED");
          lastStatus = st;
          break;
        }
        lastStatus = Security.recordFallbackFailure();
        logSummary.push("#" + attempt + ": FAIL" + (lastStatus.locked ? " -> LOCKOUT" : ""));
      }
      syncRateLimitUi();
      var entry4 = await logWorm(
        "CYBER_BRUTEFORCE",
        "FALLBACK_CODE",
        "LOCKED_OUT",
        logSummary.join(", ")
      );
      byId("cyber-worm-status").classList.add("is-hidden");
      renderCyberResult(
        "Cyber 4: 8-Digit Fallback Brute-Force Flood Stopped",
        "RATE-LIMIT LOCKOUT",
        "MAX_5_ATTEMPTS_EXCEEDED",
        "Simulated 6 rapid automated guesses on the torn-QR backup code. After the 5th failure, RailShield automatically locked the input for 30 seconds to block brute-force guessing.",
        [
          ["Attempt Trace", logSummary.join(" | ")],
          ["Cooldown Remaining", lastStatus.remainingSec + " s (live on Tab 2)"],
          ["Policy", "5 fails / 60s → 30s Lockout"],
          ["WORM Block", "#" + entry4.index + " · " + entry4.entryHash.slice(0, 14) + "…"]
        ],
        true
      );
      return;
    }

    if (scenario === "replay") {
      var futureEpoch = Math.floor(Date.now() / 1000) + 7200; // +2 hours in future
      var futureTicket = await Crypto.signTicket({
        type: "PRS",
        pnr: "640" + randomDigits(7),
        trainNo: "12344",
        date: today,
        from: "NJP",
        to: "SDAH",
        coach: "S2",
        seat: "19",
        travelClass: "SL",
        passengerName: "Replay Suspect",
        age: 31,
        fare: 365,
        counterId: "NJP-PRS04",
        issuedAt: Crypto.getCurrentTimeStr(),
        issuedEpoch: futureEpoch
      });
      var vReplay = await runVerification(futureTicket.compactToken, {
        source: "Replay Demo",
        enforceNonceReplay: true,
        duty: { trainNo: "12344", date: today, coach: "S2" }
      });
      var latestBlock = state.wormLedger[state.wormLedger.length - 1];
      byId("cyber-worm-status").classList.add("is-hidden");
      renderCyberResult(
        "Cyber 5: Replay & Clock-Spoof Attack Blocked",
        "TIME-WINDOW BLOCK",
        vReplay.reason,
        vReplay.actionNote +
          " Additionally, unique 8-hex cryptographic nonces prevent raw captured payloads from being replayed.",
        [
          ["Spoofed Offset", "+120 minutes ahead"],
          ["Allowed Skew", "+5 minutes max (+300s)"],
          ["Ticket Nonce", futureTicket.ticket.nonce],
          ["WORM Block", "#" + latestBlock.index + " · " + latestBlock.entryHash.slice(0, 14) + "…"]
        ],
        true
      );
      return;
    }

    if (scenario === "audit-tamper") {
      if (state.wormLedger.length < 2) {
        await logWorm("AUDIT_SEED", "SYSTEM", "OK", "Baseline entry before insider tamper test");
      }
      var targetIdx = 0;
      var cloned = state.wormLedger.map(function (b) {
        return Object.assign({}, b);
      });
      var originalDetail = cloned[targetIdx].detail;
      cloned[targetIdx].detail = "ALTERED_BY_INSIDER_DELETED_FRAUD";
      var checkChain = await Security.verifyWormChain(cloned);
      var entry6 = await logWorm(
        "CYBER_AUDIT_TAMPER",
        "BLOCK_" + targetIdx,
        "DETECTED",
        "Simulated tamper caught at index #" + checkChain.brokenIndex
      );
      renderCyberResult(
        "Cyber 6: Audit Log Tamper Attempt Caught (Insider Threat)",
        "WORM TAMPER ALERT",
        "SHA256_CHAIN_BROKEN",
        "Simulated a corrupt staff member silently modifying block #" +
          targetIdx +
          " in a copy of the audit ledger (live ledger preserved intact). Recomputing the SHA-256 hash chain pinpointed the exact tampered block immediately.",
        [
          ["Broken Block Index", "Block #" + checkChain.brokenIndex + " of " + checkChain.totalEntries],
          ["Original Detail", originalDetail.slice(0, 28) + (originalDetail.length > 28 ? "…" : "")],
          ["Expected / Actual Hash", checkChain.expectedHash.slice(0, 10) + "… ≠ " + checkChain.actualHash.slice(0, 10) + "…"],
          ["Real Chain Status", "INTACT · Logged #" + entry6.index]
        ],
        true
      );
      await verifyAuditChainBothViews();
    }
  }

  function registerServiceWorker() {
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("./sw.js").catch(function () {
        // Ignore in restricted contexts
      });
    }
  }

  function bindEvents() {
    byId("theme-toggle").addEventListener("click", toggleTheme);

    var tabBtns = document.querySelectorAll(".tab-btn");
    for (var i = 0; i < tabBtns.length; i++) {
      tabBtns[i].addEventListener("click", function (ev) {
        var tab = ev.currentTarget.getAttribute("data-tab");
        if (tab) switchTab(tab);
      });
    }

    byId("sim-tab-fraud").addEventListener("click", function () {
      switchSimSubTab("fraud");
    });
    byId("sim-tab-cyber").addEventListener("click", function () {
      switchSimSubTab("cyber");
    });

    byId("type-btn-prs").addEventListener("click", function () {
      setTicketType("PRS");
    });
    byId("type-btn-uts").addEventListener("click", function () {
      setTicketType("UTS");
    });

    byId("preset-darjeeling").addEventListener("click", function () {
      applyPreset("darjeeling");
    });
    byId("preset-rajdhani").addEventListener("click", function () {
      applyPreset("rajdhani");
    });
    byId("preset-uts-sguj").addEventListener("click", function () {
      applyPreset("uts-sguj");
    });
    byId("preset-uts-hwh").addEventListener("click", function () {
      applyPreset("uts-hwh");
    });

    byId("ticket-form").addEventListener("submit", function (ev) {
      issueTicketFromForm(ev, false);
    });

    byId("btn-send-to-tte").addEventListener("click", async function () {
      if (!state.currentIssued) return;
      var issued = state.currentIssued;
      byId("tte-ticket-queue").value = issued.ticket.id;
      byId("tte-payload-input").value = issued.compactToken;
      byId("tte-fallback-input").value = issued.fallbackFormatted;
      if (issued.ticket.type === "PRS") {
        byId("tte-train").value = issued.ticket.trainNo;
        byId("tte-coach").value = issued.ticket.coach;
        byId("tte-date").value = issued.ticket.date;
      }
      switchTab("verifier");
      var v = await runVerification(issued.compactToken, {
        source: "Counter Hand-off",
        skipLock: false
      });
      renderVerifierVerdict(v);
    });

    byId("btn-download-png").addEventListener("click", downloadCurrentTicketPng);

    byId("btn-cancel-ticket").addEventListener("click", async function () {
      if (!state.currentIssued) return;
      await cancelTicketById(state.currentIssued.ticket.id, "Cancelled at Counter");
      showToast("Ticket cancelled and signed into offline list.", "warning");
    });

    byId("btn-print-preview").addEventListener("click", function () {
      window.print();
    });

    byId("tte-ticket-queue").addEventListener("change", function (ev) {
      var id = ev.target.value;
      var item = state.issuedById[id];
      if (item) {
        byId("tte-payload-input").value = item.compactToken;
        byId("tte-fallback-input").value = item.fallbackFormatted;
      }
    });

    byId("btn-verify-selected").addEventListener("click", async function () {
      var id = byId("tte-ticket-queue").value;
      var item = state.issuedById[id];
      if (!item) {
        showToast("Pick an issued ticket from the dropdown first.", "warning");
        return;
      }
      byId("tte-payload-input").value = item.compactToken;
      byId("tte-fallback-input").value = item.fallbackFormatted;
      var v = await runVerification(item.compactToken, { source: "Ticket Queue" });
      renderVerifierVerdict(v);
    });

    byId("btn-verify-payload").addEventListener("click", async function () {
      var token = byId("tte-payload-input").value.trim();
      if (!token) {
        showToast("Paste a signed payload first.", "warning");
        return;
      }
      var v = await runVerification(token, {
        source: "Raw Payload",
        enforceNonceReplay: true
      });
      renderVerifierVerdict(v);
    });

    byId("btn-clear-payload").addEventListener("click", function () {
      byId("tte-payload-input").value = "";
      byId("tte-fallback-input").value = "";
      byId("tte-ticket-queue").value = "";
    });

    byId("btn-start-camera").addEventListener("click", startCameraScan);
    byId("btn-stop-camera").addEventListener("click", stopCameraScan);
    byId("qr-image-upload").addEventListener("change", handleQrImageUpload);
    byId("btn-verify-fallback").addEventListener("click", verifyByFallbackCode);

    byId("btn-verify-worm").addEventListener("click", verifyAuditChainBothViews);
    byId("btn-cyber-verify-worm").addEventListener("click", verifyAuditChainBothViews);

    byId("btn-reset-logs").addEventListener("click", async function () {
      state.scanLocks = Object.create(null);
      state.wormLedger = [];
      state.lastProof = null;
      Security.resetNonces();
      Security.resetRateLimit();
      syncRateLimitUi();
      byId("last-proof-latency").textContent = "—";
      byId("last-proof-meta").textContent = "No scan performed yet.";
      await logWorm("CHAIN_RESET", "SYSTEM", "OK", "Fresh genesis WORM chain started");
      byId("worm-status-box").classList.add("is-hidden");
      byId("cyber-worm-status").classList.add("is-hidden");
      showToast("Cleared scan logs, nonces, and reset rate-limit.");
    });

    var simBtns = document.querySelectorAll(".sim-run-btn");
    for (var k = 0; k < simBtns.length; k++) {
      simBtns[k].addEventListener("click", function (ev) {
        var scenario = ev.currentTarget.getAttribute("data-sim");
        if (scenario) runSimulatorScenario(scenario);
      });
    }

    var cyberBtns = document.querySelectorAll(".cyber-run-btn");
    for (var c = 0; c < cyberBtns.length; c++) {
      cyberBtns[c].addEventListener("click", function (ev) {
        var scenario = ev.currentTarget.getAttribute("data-cyber");
        if (scenario) runCyberScenario(scenario);
      });
    }

    byId("btn-sim-open-verifier").addEventListener("click", function () {
      switchTab("verifier");
    });
  }

  async function init() {
    syncThemeButton();
    bindEvents();
    updateBarcodeSupportMessage();
    syncRateLimitUi();

    var today = Crypto.getTodayIsoDate();
    byId("prs-date").value = today;
    byId("uts-date").value = today;
    byId("tte-date").value = today;

    try {
      var info = await Crypto.initHsm();
      byId("hsm-kid-value").textContent = info.kid;
      byId("crypto-algo-label").textContent = info.algorithmLabel;
      await reSignRevocationList();
      await logWorm("HSM_INIT", info.kid, "PINNED", info.algorithmLabel + " FP=" + info.publicKeyFingerprint);
      await issueTicketFromForm(null, true);
    } catch (err) {
      byId("hsm-kid-value").textContent = "UNAVAILABLE";
      showToast(err.message || "Web Crypto initialization failed.", "error");
    }

    registerServiceWorker();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
