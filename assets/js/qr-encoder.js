(function (global) {
  "use strict";

  // ISO/IEC 18004 EC Level H block specifications for Versions 1..20:
  // [ecCodewordsPerBlock, group1Blocks, group1DataCW, group2Blocks, group2DataCW]
  var EC_H_SPECS = [
    null,
    [17, 1, 9, 0, 0],     // V1  (9 bytes data max excl. hdr)
    [28, 1, 16, 0, 0],    // V2
    [22, 2, 13, 0, 0],    // V3
    [16, 4, 9, 0, 0],     // V4
    [22, 2, 11, 2, 12],   // V5
    [28, 4, 15, 0, 0],    // V6
    [26, 4, 13, 1, 14],   // V7
    [26, 4, 14, 2, 15],   // V8
    [24, 4, 12, 4, 13],   // V9
    [28, 6, 15, 2, 16],   // V10
    [24, 3, 12, 8, 13],   // V11
    [28, 7, 14, 4, 15],   // V12
    [22, 12, 11, 4, 12],  // V13
    [24, 11, 12, 5, 13],  // V14
    [24, 11, 12, 7, 13],  // V15
    [30, 3, 15, 13, 16],  // V16
    [28, 2, 14, 17, 15],  // V17
    [28, 2, 14, 19, 15],  // V18
    [26, 9, 13, 16, 14],  // V19
    [28, 15, 15, 10, 16]  // V20
  ];

  // Alignment pattern center coordinates for Versions 1..20
  var ALIGN_POS = [
    null,
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34],
    [6, 22, 38],
    [6, 24, 42],
    [6, 26, 46],
    [6, 28, 50],
    [6, 30, 54],
    [6, 32, 58],
    [6, 34, 62],
    [6, 26, 46, 66],
    [6, 26, 48, 70],
    [6, 26, 50, 74],
    [6, 30, 54, 78],
    [6, 30, 56, 82],
    [6, 30, 58, 86],
    [6, 34, 62, 90]
  ];

  // Remainder bits after all codewords are placed
  var REMAINDER_BITS = [
    0, 0, 7, 7, 7, 7, 7, 0, 0, 0, 0, 0, 0, 0, 3, 3, 3, 3, 3, 3, 3
  ];

  // GF(256) log/exp tables with primitive polynomial 0x11D
  var GF_EXP = new Uint8Array(512);
  var GF_LOG = new Uint8Array(256);
  (function initGalois() {
    var x = 1;
    for (var i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) {
        x ^= 0x11d;
      }
    }
    for (var j = 255; j < 512; j++) {
      GF_EXP[j] = GF_EXP[j - 255];
    }
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function rsGeneratorPoly(degree) {
    var poly = new Uint8Array(degree + 1);
    poly[0] = 1;
    for (var i = 0; i < degree; i++) {
      var next = new Uint8Array(degree + 1);
      var factor = GF_EXP[i];
      for (var j = 0; j <= i; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }

  function rsComputeRemainder(data, ecCount) {
    var gen = rsGeneratorPoly(ecCount);
    var res = new Uint8Array(ecCount);
    for (var i = 0; i < data.length; i++) {
      var factor = data[i] ^ res[0];
      res.copyWithin(0, 1);
      res[ecCount - 1] = 0;
      if (factor !== 0) {
        for (var j = 0; j < ecCount; j++) {
          res[j] ^= gfMul(gen[j + 1], factor);
        }
      }
    }
    return res;
  }

  function bchFormatBits(mask) {
    // EC Level H = 0b10
    var data = (2 << 3) | mask;
    var rem = data << 10;
    for (var i = 4; i >= 0; i--) {
      if ((rem >>> (i + 10)) & 1) {
        rem ^= 0x537 << i;
      }
    }
    return ((data << 10) | rem) ^ 0x5412;
  }

  function bchVersionBits(version) {
    var rem = version << 12;
    for (var i = 5; i >= 0; i--) {
      if ((rem >>> (i + 12)) & 1) {
        rem ^= 0x1f25 << i;
      }
    }
    return (version << 12) | rem;
  }

  function getTotalDataCodewords(version) {
    var s = EC_H_SPECS[version];
    return s[1] * s[2] + s[3] * s[4];
  }

  function selectVersion(byteLen) {
    for (var v = 1; v <= 20; v++) {
      var countBits = v <= 9 ? 8 : 16;
      var totalBits = 4 + countBits + byteLen * 8;
      var capBits = getTotalDataCodewords(v) * 8;
      if (totalBits <= capBits) {
        return v;
      }
    }
    throw new Error("Payload exceeds QR Version 20-H capacity (" + byteLen + " bytes).");
  }

  function appendBits(bits, val, len) {
    for (var i = len - 1; i >= 0; i--) {
      bits.push((val >>> i) & 1);
    }
  }

  function encodeDataCodewords(bytes, version) {
    var totalDataCw = getTotalDataCodewords(version);
    var countBits = version <= 9 ? 8 : 16;
    var bits = [];

    // Byte mode indicator = 0100
    appendBits(bits, 0x4, 4);
    appendBits(bits, bytes.length, countBits);
    for (var i = 0; i < bytes.length; i++) {
      appendBits(bits, bytes[i], 8);
    }

    var maxBits = totalDataCw * 8;
    var terminator = Math.min(4, maxBits - bits.length);
    appendBits(bits, 0, terminator);

    while (bits.length % 8 !== 0) {
      bits.push(0);
    }

    var data = new Uint8Array(totalDataCw);
    var byteIdx = 0;
    for (var b = 0; b < bits.length; b += 8) {
      var v = 0;
      for (var k = 0; k < 8; k++) {
        v = (v << 1) | bits[b + k];
      }
      data[byteIdx++] = v;
    }

    var pad = [0xec, 0x11];
    var p = 0;
    while (byteIdx < totalDataCw) {
      data[byteIdx++] = pad[p & 1];
      p++;
    }
    return data;
  }

  function interleaveBlocks(data, version) {
    var spec = EC_H_SPECS[version];
    var ecPerBlock = spec[0];
    var g1Blocks = spec[1];
    var g1Data = spec[2];
    var g2Blocks = spec[3];
    var g2Data = spec[4];

    var dataBlocks = [];
    var ecBlocks = [];
    var offset = 0;

    for (var i = 0; i < g1Blocks; i++) {
      var b1 = data.slice(offset, offset + g1Data);
      offset += g1Data;
      dataBlocks.push(b1);
      ecBlocks.push(rsComputeRemainder(b1, ecPerBlock));
    }
    for (var j = 0; j < g2Blocks; j++) {
      var b2 = data.slice(offset, offset + g2Data);
      offset += g2Data;
      dataBlocks.push(b2);
      ecBlocks.push(rsComputeRemainder(b2, ecPerBlock));
    }

    var maxDataLen = Math.max(g1Data, g2Data);
    var out = [];
    for (var c = 0; c < maxDataLen; c++) {
      for (var bi = 0; bi < dataBlocks.length; bi++) {
        if (c < dataBlocks[bi].length) {
          out.push(dataBlocks[bi][c]);
        }
      }
    }
    for (var e = 0; e < ecPerBlock; e++) {
      for (var ei = 0; ei < ecBlocks.length; ei++) {
        out.push(ecBlocks[ei][e]);
      }
    }
    return new Uint8Array(out);
  }

  function createMatrix(size) {
    var grid = new Array(size);
    var isFunc = new Array(size);
    for (var r = 0; r < size; r++) {
      grid[r] = new Uint8Array(size);
      isFunc[r] = new Uint8Array(size);
    }
    return { size: size, grid: grid, isFunc: isFunc };
  }

  function setFunc(m, r, c, dark) {
    if (r < 0 || c < 0 || r >= m.size || c >= m.size) return;
    m.grid[r][c] = dark ? 1 : 0;
    m.isFunc[r][c] = 1;
  }

  function placeFinder(m, top, left) {
    for (var dr = -1; dr <= 7; dr++) {
      for (var dc = -1; dc <= 7; dc++) {
        var r = top + dr;
        var c = left + dc;
        if (r < 0 || c < 0 || r >= m.size || c >= m.size) continue;
        var inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        var dark = false;
        if (inOuter) {
          var border = dr === 0 || dr === 6 || dc === 0 || dc === 6;
          var core = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
          dark = border || core;
        }
        setFunc(m, r, c, dark);
      }
    }
  }

  function placeAlignment(m, cr, cc) {
    for (var dr = -2; dr <= 2; dr++) {
      for (var dc = -2; dc <= 2; dc++) {
        var d = Math.max(Math.abs(dr), Math.abs(dc));
        setFunc(m, cr + dr, cc + dc, d !== 1);
      }
    }
  }

  function placeFormatInfo(m, mask) {
    var bits = bchFormatBits(mask);
    var size = m.size;
    for (var i = 0; i <= 5; i++) {
      setFunc(m, 8, i, ((bits >>> (14 - i)) & 1) === 1);
    }
    setFunc(m, 8, 7, ((bits >>> 8) & 1) === 1);
    setFunc(m, 8, 8, ((bits >>> 7) & 1) === 1);
    setFunc(m, 7, 8, ((bits >>> 6) & 1) === 1);
    for (var j = 9; j <= 14; j++) {
      setFunc(m, 14 - j, 8, ((bits >>> (14 - j)) & 1) === 1);
    }

    // Bottom-left vertical (bits 14..8, bottom to top)
    for (var k = 0; k <= 6; k++) {
      setFunc(m, size - 1 - k, 8, ((bits >>> (14 - k)) & 1) === 1);
    }
    // Top-right horizontal (bits 7..0, left to right)
    for (var t = 7; t <= 14; t++) {
      setFunc(m, 8, size - 15 + t, ((bits >>> (14 - t)) & 1) === 1);
    }
    setFunc(m, size - 8, 8, true); // Dark module
  }

  function placeVersionInfo(m, version) {
    if (version < 7) return;
    var bits = bchVersionBits(version);
    var size = m.size;
    for (var i = 0; i < 18; i++) {
      var bit = ((bits >>> i) & 1) === 1;
      var a = size - 11 + (i % 3);
      var b = Math.floor(i / 3);
      setFunc(m, b, a, bit);
      setFunc(m, a, b, bit);
    }
  }

  function placeData(m, allCodewords, version) {
    var size = m.size;
    var bits = [];
    for (var i = 0; i < allCodewords.length; i++) {
      for (var k = 7; k >= 0; k--) {
        bits.push((allCodewords[i] >>> k) & 1);
      }
    }
    var rem = REMAINDER_BITS[version] || 0;
    for (var z = 0; z < rem; z++) {
      bits.push(0);
    }

    var bitIdx = 0;
    var upward = true;
    for (var col = size - 1; col > 0; col -= 2) {
      if (col === 6) col--;
      for (var step = 0; step < size; step++) {
        var row = upward ? size - 1 - step : step;
        for (var dx = 0; dx < 2; dx++) {
          var c = col - dx;
          if (!m.isFunc[row][c]) {
            m.grid[row][c] = bitIdx < bits.length ? bits[bitIdx++] : 0;
          }
        }
      }
      upward = !upward;
    }
  }

  function maskFn(mask, r, c) {
    switch (mask) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
      case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
      case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
      default: return false;
    }
  }

  function applyMask(m, mask) {
    var out = createMatrix(m.size);
    for (var r = 0; r < m.size; r++) {
      for (var c = 0; c < m.size; c++) {
        out.isFunc[r][c] = m.isFunc[r][c];
        if (m.isFunc[r][c]) {
          out.grid[r][c] = m.grid[r][c];
        } else {
          out.grid[r][c] = m.grid[r][c] ^ (maskFn(mask, r, c) ? 1 : 0);
        }
      }
    }
    return out;
  }

  function scoreRunPenalty(line) {
    var penalty = 0;
    var runLen = 1;
    for (var i = 1; i < line.length; i++) {
      if (line[i] === line[i - 1]) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
    return penalty;
  }

  function computePenalty(m) {
    var n = m.size;
    var g = m.grid;
    var penalty = 0;
    var darkCount = 0;

    // Rule 1: Runs in rows and columns
    var colArr = new Uint8Array(n);
    for (var r = 0; r < n; r++) {
      penalty += scoreRunPenalty(g[r]);
      for (var c = 0; c < n; c++) {
        darkCount += g[r][c];
        colArr[c] = g[c][r];
      }
      penalty += scoreRunPenalty(colArr);
    }

    // Rule 2: 2x2 blocks
    for (var r2 = 0; r2 < n - 1; r2++) {
      for (var c2 = 0; c2 < n - 1; c2++) {
        var sum = g[r2][c2] + g[r2][c2 + 1] + g[r2 + 1][c2] + g[r2 + 1][c2 + 1];
        if (sum === 0 || sum === 4) penalty += 3;
      }
    }

    // Rule 3: Finder-like patterns
    var pat1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
    var pat2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
    for (var r3 = 0; r3 < n; r3++) {
      for (var c3 = 0; c3 <= n - 11; c3++) {
        var m1 = true, m2 = true, v1 = true, v2 = true;
        for (var k = 0; k < 11; k++) {
          var hVal = g[r3][c3 + k];
          var vVal = g[c3 + k][r3];
          if (hVal !== pat1[k]) m1 = false;
          if (hVal !== pat2[k]) m2 = false;
          if (vVal !== pat1[k]) v1 = false;
          if (vVal !== pat2[k]) v2 = false;
        }
        if (m1 || m2) penalty += 40;
        if (v1 || v2) penalty += 40;
      }
    }

    // Rule 4: Dark module balance
    var pct = (darkCount * 100) / (n * n);
    var prev5 = Math.floor(pct / 5) * 5;
    var next5 = prev5 + 5;
    penalty += Math.min(Math.abs(prev5 - 50), Math.abs(next5 - 50)) * 2;

    return penalty;
  }

  function encodeQR(text) {
    var encoder = new TextEncoder();
    var bytes = encoder.encode(String(text));
    var version = selectVersion(bytes.length);
    var size = 17 + 4 * version;

    var base = createMatrix(size);
    placeFinder(base, 0, 0);
    placeFinder(base, 0, size - 7);
    placeFinder(base, size - 7, 0);

    // Timing patterns
    for (var i = 8; i < size - 8; i++) {
      setFunc(base, 6, i, i % 2 === 0);
      setFunc(base, i, 6, i % 2 === 0);
    }

    // Alignment patterns
    var coords = ALIGN_POS[version];
    for (var rIdx = 0; rIdx < coords.length; rIdx++) {
      for (var cIdx = 0; cIdx < coords.length; cIdx++) {
        var ar = coords[rIdx];
        var ac = coords[cIdx];
        var overlapsTopLeft = ar <= 8 && ac <= 8;
        var overlapsTopRight = ar <= 8 && ac >= size - 9;
        var overlapsBotLeft = ar >= size - 9 && ac <= 8;
        if (!overlapsTopLeft && !overlapsTopRight && !overlapsBotLeft) {
          placeAlignment(base, ar, ac);
        }
      }
    }

    // Reserve format info + version info areas before placing data
    placeFormatInfo(base, 0);
    placeVersionInfo(base, version);

    var dataCw = encodeDataCodewords(bytes, version);
    var allCw = interleaveBlocks(dataCw, version);
    placeData(base, allCw, version);

    var bestMask = 0;
    var bestPenalty = Infinity;
    var bestMatrix = null;
    for (var mask = 0; mask < 8; mask++) {
      var candidate = applyMask(base, mask);
      placeFormatInfo(candidate, mask);
      var pen = computePenalty(candidate);
      if (pen < bestPenalty) {
        bestPenalty = pen;
        bestMask = mask;
        bestMatrix = candidate;
      }
    }

    return {
      version: version,
      ecLevel: "H",
      mask: bestMask,
      size: size,
      byteLength: bytes.length,
      modules: bestMatrix.grid
    };
  }

  function drawMicroDotBorder(ctx, canvasSize, borderWidth, degraded) {
    var spacing = degraded ? 4 : 3;
    var dotRadius = degraded ? 1.45 : 0.78;
    ctx.save();
    for (var y = 2; y < canvasSize - 2; y += spacing) {
      for (var x = 2; x < canvasSize - 2; x += spacing) {
        var inBorder =
          x < borderWidth ||
          x > canvasSize - borderWidth ||
          y < borderWidth ||
          y > canvasSize - borderWidth;
        if (!inBorder) continue;
        var phase = ((x * 7 + y * 13) % 11) / 11;
        if (degraded) {
          // Simulate photocopy Moiré aliasing & ink bleed
          var band = Math.sin((x + y) * 0.28) * 0.5 + 0.5;
          ctx.fillStyle = band > 0.45 ? "rgba(185, 28, 28, 0.52)" : "rgba(15, 23, 42, 0.34)";
        } else {
          ctx.fillStyle = phase > 0.5 ? "rgba(11, 37, 69, 0.36)" : "rgba(19, 64, 116, 0.22)";
        }
        ctx.beginPath();
        ctx.arc(x, y, dotRadius, 0, Math.PI * 2);
        ctx.fill();
      }
    }
    // Thin inner & outer hairline registration frame
    ctx.strokeStyle = degraded ? "rgba(220, 38, 38, 0.55)" : "rgba(11, 37, 69, 0.28)";
    ctx.lineWidth = 1;
    ctx.strokeRect(1.5, 1.5, canvasSize - 3, canvasSize - 3);
    ctx.strokeRect(
      borderWidth - 0.5,
      borderWidth - 0.5,
      canvasSize - borderWidth * 2 + 1,
      canvasSize - borderWidth * 2 + 1
    );
    ctx.restore();
  }

  function renderQRToCanvas(canvas, text, options) {
    var opts = options || {};
    var qr = encodeQR(text);
    var targetSize = opts.size || 240;
    var microBorder = opts.microBorder !== false;
    var degraded = opts.degraded === true;
    var quietModules = 4;
    var borderPx = microBorder ? 12 : 0;
    var innerSize = targetSize - borderPx * 2;
    var totalModules = qr.size + quietModules * 2;
    var modulePx = Math.max(2, Math.floor(innerSize / totalModules));
    var actualQrSize = modulePx * totalModules;
    var finalCanvasSize = actualQrSize + borderPx * 2;

    canvas.width = finalCanvasSize;
    canvas.height = finalCanvasSize;

    var ctx = canvas.getContext("2d");
    ctx.fillStyle = "#FFFFFF";
    ctx.fillRect(0, 0, finalCanvasSize, finalCanvasSize);

    if (microBorder) {
      drawMicroDotBorder(ctx, finalCanvasSize, borderPx, degraded);
    }

    var offset = borderPx + quietModules * modulePx;
    ctx.fillStyle = degraded ? "#374151" : "#000000";
    for (var r = 0; r < qr.size; r++) {
      for (var c = 0; c < qr.size; c++) {
        if (qr.modules[r][c]) {
          ctx.fillRect(
            offset + c * modulePx,
            offset + r * modulePx,
            modulePx,
            modulePx
          );
        }
      }
    }

    if (opts.simulateTear) {
      ctx.save();
      ctx.fillStyle = "#FFFFFF";
      ctx.beginPath();
      ctx.arc(finalCanvasSize * 0.72, finalCanvasSize * 0.68, finalCanvasSize * 0.17, 0, Math.PI * 2);
      ctx.fill();
      ctx.strokeStyle = "#DC2626";
      ctx.lineWidth = 2;
      ctx.setLineDash([4, 3]);
      ctx.stroke();
      ctx.restore();
    }

    return qr;
  }

  function renderThermalTicketCanvas(issued, options) {
    var opts = options || {};
    var ticket = issued.ticket;
    var width = 760;
    var height = 430;
    var canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    var ctx = canvas.getContext("2d");

    // Thermal paper background
    ctx.fillStyle = "#FBF9F2";
    ctx.fillRect(0, 0, width, height);

    // Subtle security guilloche lines
    ctx.save();
    ctx.strokeStyle = "rgba(19, 64, 116, 0.055)";
    ctx.lineWidth = 1;
    for (var y = 66; y < height - 40; y += 16) {
      ctx.beginPath();
      for (var x = 0; x <= width; x += 20) {
        var wave = Math.sin(x * 0.03 + y * 0.08) * 3;
        if (x === 0) ctx.moveTo(x, y + wave);
        else ctx.lineTo(x, y + wave);
      }
      ctx.stroke();
    }
    ctx.restore();

    // Header bar
    ctx.fillStyle = "#0B2545";
    ctx.fillRect(0, 0, width, 62);
    ctx.fillStyle = "#FFFFFF";
    ctx.font = "bold 20px system-ui, -apple-system, Segoe UI, sans-serif";
    ctx.fillText("INDIAN RAILWAYS  ·  RAILSHIELD SIGNED TICKET", 24, 30);
    ctx.fillStyle = "#93C5FD";
    ctx.font = "12px ui-monospace, SFMono-Regular, Consolas, monospace";
    ctx.fillText(
      "IC0000000192  |  " +
        (ticket.type === "PRS" ? "RESERVED (PRS)" : "UNRESERVED (UTS)") +
        "  |  OFFLINE CRYPTO-SEALED",
      24,
      50
    );

    // Outer border
    ctx.strokeStyle = "#0B2545";
    ctx.lineWidth = 2;
    ctx.strokeRect(1, 1, width - 2, height - 2);

    // Left details column
    var lx = 26;
    ctx.fillStyle = "#0F172A";
    ctx.font = "bold 14px ui-monospace, SFMono-Regular, Consolas, monospace";
    ctx.fillText(
      (ticket.type === "PRS" ? "PNR: " : "UTS NO: ") + ticket.id,
      lx,
      94
    );

    ctx.fillStyle = "#134074";
    ctx.font = "bold 28px system-ui, -apple-system, Segoe UI, sans-serif";
    ctx.fillText(ticket.from + "  →  " + ticket.to, lx, 134);

    ctx.fillStyle = "#334155";
    ctx.font = "14px system-ui, -apple-system, Segoe UI, sans-serif";
    if (ticket.type === "PRS") {
      ctx.fillText("Train: " + ticket.trainNo + "   |   Date: " + ticket.date, lx, 168);
      ctx.fillText(
        "Coach/Seat: " + ticket.coach + " - " + ticket.seat + "   |   Class: " + ticket.travelClass,
        lx,
        196
      );
      ctx.fillText(
        "Passenger: " + ticket.passengerName + " (" + ticket.age + " yrs)",
        lx,
        224
      );
    } else {
      ctx.fillText("Journey Type: " + (ticket.journeyType === "R" ? "Return" : "Single") + "   |   Date: " + ticket.date, lx, 168);
      ctx.fillText("Passengers: " + ticket.passengers + " Adult(s)   |   Class: GENERAL (II)", lx, 196);
      ctx.fillText("Issued Time: " + ticket.issuedAt + " (Valid as per UTS rules)", lx, 224);
    }

    // Fare badge
    ctx.fillStyle = "#059669";
    ctx.fillRect(lx, 246, 152, 42);
    ctx.fillStyle = "#FFFFFF";
    ctx.font = "bold 20px system-ui, -apple-system, Segoe UI, sans-serif";
    ctx.fillText("FARE ₹" + ticket.fare, lx + 16, 274);

    // Fallback code box
    ctx.fillStyle = "#F1F5F9";
    ctx.strokeStyle = "#94A3B8";
    ctx.lineWidth = 1;
    ctx.fillRect(lx, 306, 260, 56);
    ctx.strokeRect(lx, 306, 260, 56);
    ctx.fillStyle = "#475569";
    ctx.font = "bold 10px system-ui, -apple-system, Segoe UI, sans-serif";
    ctx.fillText("8-DIGIT SIGNED FALLBACK CODE (TORN QR)", lx + 12, 324);
    ctx.fillStyle = "#0B2545";
    ctx.font = "bold 22px ui-monospace, SFMono-Regular, Consolas, monospace";
    ctx.fillText(issued.fallbackFormatted, lx + 12, 350);

    // Footer metadata
    ctx.fillStyle = "#475569";
    ctx.font = "11px ui-monospace, SFMono-Regular, Consolas, monospace";
    ctx.fillText(
      "KID: " + issued.kid + "  |  CTR: " + ticket.counterId + "  |  " + issued.schemaVersion,
      lx,
      392
    );
    ctx.fillText(
      "Micro-dot border detects color photocopy Moiré blur. Offline verifiable.",
      lx,
      410
    );

    // Render crisp QR canvas on right side
    var qrCanvas = document.createElement("canvas");
    var qrMeta = renderQRToCanvas(qrCanvas, issued.compactToken, {
      size: 268,
      microBorder: true,
      degraded: opts.degraded === true
    });
    var qx = width - qrCanvas.width - 26;
    var qy = 84;
    ctx.drawImage(qrCanvas, qx, qy);

    ctx.fillStyle = "#334155";
    ctx.font = "bold 10px ui-monospace, SFMono-Regular, Consolas, monospace";
    ctx.fillText(
      "QR V" + qrMeta.version + "-H (30% ECC) · COPY-EVIDENT BORDER",
      qx,
      qy + qrCanvas.height + 18
    );

    // Tear-off notch markers
    ctx.strokeStyle = "#CBD5E1";
    ctx.setLineDash([6, 5]);
    ctx.beginPath();
    ctx.moveTo(436, 74);
    ctx.lineTo(436, height - 18);
    ctx.stroke();

    return canvas;
  }

  global.RailShieldQR = {
    encodeQR: encodeQR,
    renderQRToCanvas: renderQRToCanvas,
    renderThermalTicketCanvas: renderThermalTicketCanvas
  };
})(window);
