// Agent Inspecto - minimal XLSX writer for the local Vault page.
//
// No dependencies: an .xlsx is a zip of XML parts, so this builds the
// six parts Excel/LibreOffice need and stores them uncompressed
// (zip "stored" entries - vaults are small, compression buys nothing
// and stored entries keep the writer tiny and auditable).
//
// Safety properties, both load-bearing because cells hold secrets:
//  - every cell is t="inlineStr", never a formula cell, so a value
//    starting with "=", "+", "-" or "@" cannot execute; cells whose
//    text would look like a formula additionally carry the
//    quotePrefix style so spreadsheet apps keep them as text even
//    after copy/paste round-trips. The stored text itself is exact.
//  - XML metacharacters are escaped and characters that are illegal
//    in XML 1.0 are stripped, so a hostile entry name/value cannot
//    break out of its cell.
// Loaded as a classic script by vault.html (global InspectoVaultXlsx)
// and require()-able from the Node test suite.
(function (root, factory) {
  "use strict";
  var api = factory();
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  if (root) root.InspectoVaultXlsx = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var MAX_CELL_CHARS = 32767; // hard Excel cell limit

  // ---- CRC-32 (zip) ----
  var CRC_TABLE = null;
  function crc32(bytes) {
    if (!CRC_TABLE) {
      CRC_TABLE = new Int32Array(256);
      for (var n = 0; n < 256; n++) {
        var c = n;
        for (var k = 0; k < 8; k++) {
          c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
        }
        CRC_TABLE[n] = c;
      }
    }
    var crc = 0xffffffff;
    for (var i = 0; i < bytes.length; i++) {
      crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
    }
    return (crc ^ 0xffffffff) >>> 0;
  }

  // ---- zip with stored (uncompressed) entries ----
  function dosDateTime(date) {
    var d = date instanceof Date && !isNaN(date) ? date : new Date();
    var year = Math.min(2107, Math.max(1980, d.getFullYear()));
    var dosDate = ((year - 1980) << 9) |
      ((d.getMonth() + 1) << 5) | d.getDate();
    var dosTime = (d.getHours() << 11) | (d.getMinutes() << 5) |
      Math.floor(d.getSeconds() / 2);
    return { date: dosDate, time: dosTime };
  }

  function zipStored(parts, date) {
    var enc = new TextEncoder();
    var stamp = dosDateTime(date);
    var chunks = [];
    var central = [];
    var offset = 0;
    parts.forEach(function (part) {
      var name = enc.encode(part.name);
      var data = typeof part.data === "string"
        ? enc.encode(part.data) : part.data;
      var crc = crc32(data);
      var local = new DataView(new ArrayBuffer(30));
      local.setUint32(0, 0x04034b50, true); // local file header
      local.setUint16(4, 20, true);         // version needed
      local.setUint16(6, 0x0800, true);     // UTF-8 filename flag
      local.setUint16(8, 0, true);          // method: stored
      local.setUint16(10, stamp.time, true);
      local.setUint16(12, stamp.date, true);
      local.setUint32(14, crc, true);
      local.setUint32(18, data.length, true);
      local.setUint32(22, data.length, true);
      local.setUint16(26, name.length, true);
      local.setUint16(28, 0, true);         // extra length
      chunks.push(new Uint8Array(local.buffer), name, data);

      var cen = new DataView(new ArrayBuffer(46));
      cen.setUint32(0, 0x02014b50, true);   // central directory
      cen.setUint16(4, 20, true);           // version made by
      cen.setUint16(6, 20, true);           // version needed
      cen.setUint16(8, 0x0800, true);
      cen.setUint16(10, 0, true);
      cen.setUint16(12, stamp.time, true);
      cen.setUint16(14, stamp.date, true);
      cen.setUint32(16, crc, true);
      cen.setUint32(20, data.length, true);
      cen.setUint32(24, data.length, true);
      cen.setUint16(28, name.length, true);
      // extra/comment/disk/attrs stay 0
      cen.setUint32(42, offset, true);      // local header offset
      central.push(new Uint8Array(cen.buffer), name);
      offset += 30 + name.length + data.length;
    });
    var centralSize = central.reduce(function (n, c) {
      return n + c.length;
    }, 0);
    var end = new DataView(new ArrayBuffer(22));
    end.setUint32(0, 0x06054b50, true);     // end of central directory
    end.setUint16(8, parts.length, true);
    end.setUint16(10, parts.length, true);
    end.setUint32(12, centralSize, true);
    end.setUint32(16, offset, true);
    var all = chunks.concat(central, [new Uint8Array(end.buffer)]);
    var total = all.reduce(function (n, c) { return n + c.length; }, 0);
    var out = new Uint8Array(total);
    var at = 0;
    all.forEach(function (c) { out.set(c, at); at += c.length; });
    return out;
  }

  // ---- XML ----
  function xmlText(value) {
    // Strip characters XML 1.0 forbids (keeps tab/LF/CR), then escape.
    return String(value)
      .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&apos;");
  }

  // Would a spreadsheet read this text as a formula if it ever landed
  // in a cell without an explicit string type?
  function looksLikeFormula(text) {
    return /^[\s\t\r]*[=+\-@|%]/.test(text);
  }

  function colName(index) { // 0 -> A
    var name = "";
    var n = index + 1;
    while (n > 0) {
      var rem = (n - 1) % 26;
      name = String.fromCharCode(65 + rem) + name;
      n = Math.floor((n - 1) / 26);
    }
    return name;
  }

  // Style indexes in styles.xml cellXfs: 0 default, 1 bold header,
  // 2 quotePrefix (formula-looking text kept as text).
  function cellXml(rowIndex, colIndex, text, styleIndex) {
    var ref = colName(colIndex) + (rowIndex + 1);
    var style = styleIndex ? ' s="' + styleIndex + '"' : "";
    var preserve = /^\s|\s$/.test(text) ? ' xml:space="preserve"' : "";
    return '<c r="' + ref + '"' + style + ' t="inlineStr"><is><t' +
      preserve + ">" + xmlText(text) + "</t></is></c>";
  }

  function valueText(value) {
    if (value === null || value === undefined) return "";
    if (typeof value === "string") return value;
    return JSON.stringify(value);
  }

  function updatedText(updatedAt) {
    var n = Number(updatedAt);
    if (!n || !isFinite(n)) return "";
    var d = new Date(n);
    return isNaN(d) ? "" : d.toISOString();
  }

  var HEADERS = ["Name", "Kind", "Value", "Updated (UTC)"];

  // rows: [{name, kind, value, updatedAt}] -> Uint8Array (.xlsx bytes)
  function buildVaultXlsx(rows, opts) {
    var list = Array.isArray(rows) ? rows : [];
    var sheetRows = [];
    sheetRows.push("<row r=\"1\">" + HEADERS.map(function (h, i) {
      return cellXml(0, i, h, 1);
    }).join("") + "</row>");
    list.forEach(function (entry, i) {
      var cells = [
        String(entry && entry.name != null ? entry.name : ""),
        String(entry && entry.kind != null ? entry.kind : ""),
        valueText(entry && entry.value),
        updatedText(entry && entry.updatedAt),
      ];
      cells.forEach(function (text) {
        if (text.length > MAX_CELL_CHARS) {
          // Never silently truncate a secret: refuse the whole export
          // and name the entry (name only, never the value).
          throw new Error("entry \"" + cells[0] + "\" is longer than " +
            "Excel's " + MAX_CELL_CHARS + "-character cell limit; " +
            "export refused rather than truncating a secret");
        }
      });
      sheetRows.push('<row r="' + (i + 2) + '">' +
        cells.map(function (text, col) {
          return cellXml(i + 1, col, text,
            looksLikeFormula(text) ? 2 : 0);
        }).join("") + "</row>");
    });

    var sheet =
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' +
      '<worksheet xmlns="http://schemas.openxmlformats.org/' +
      'spreadsheetml/2006/main">' +
      '<dimension ref="A1:D' + (list.length + 1) + '"/>' +
      '<sheetViews><sheetView workbookViewId="0">' +
      '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" ' +
      'state="frozen"/></sheetView></sheetViews>' +
      '<cols><col min="1" max="1" width="28" customWidth="1"/>' +
      '<col min="2" max="2" width="16" customWidth="1"/>' +
      '<col min="3" max="3" width="64" customWidth="1"/>' +
      '<col min="4" max="4" width="22" customWidth="1"/></cols>' +
      "<sheetData>" + sheetRows.join("") + "</sheetData>" +
      '<autoFilter ref="A1:D' + (list.length + 1) + '"/>' +
      "</worksheet>";

    var styles =
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' +
      '<styleSheet xmlns="http://schemas.openxmlformats.org/' +
      'spreadsheetml/2006/main">' +
      '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>' +
      '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>' +
      '<fills count="2"><fill><patternFill patternType="none"/></fill>' +
      '<fill><patternFill patternType="gray125"/></fill></fills>' +
      '<borders count="1"><border/></borders>' +
      '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" ' +
      'borderId="0"/></cellStyleXfs>' +
      '<cellXfs count="3">' +
      '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>' +
      '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" ' +
      'applyFont="1"/>' +
      '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" ' +
      'quotePrefix="1"/>' +
      "</cellXfs>" +
      '<cellStyles count="1"><cellStyle name="Normal" xfId="0" ' +
      'builtinId="0"/></cellStyles></styleSheet>';

    var workbook =
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' +
      '<workbook xmlns="http://schemas.openxmlformats.org/' +
      'spreadsheetml/2006/main" ' +
      'xmlns:r="http://schemas.openxmlformats.org/officeDocument/' +
      '2006/relationships"><sheets>' +
      '<sheet name="Vault" sheetId="1" r:id="rId1"/>' +
      "</sheets></workbook>";

    var contentTypes =
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' +
      '<Types xmlns="http://schemas.openxmlformats.org/package/2006/' +
      'content-types">' +
      '<Default Extension="rels" ContentType="application/vnd.' +
      'openxmlformats-package.relationships+xml"/>' +
      '<Default Extension="xml" ContentType="application/xml"/>' +
      '<Override PartName="/xl/workbook.xml" ContentType="application/' +
      'vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
      '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="' +
      "application/vnd.openxmlformats-officedocument.spreadsheetml." +
      'worksheet+xml"/>' +
      '<Override PartName="/xl/styles.xml" ContentType="application/' +
      'vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' +
      "</Types>";

    var rootRels =
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' +
      '<Relationships xmlns="http://schemas.openxmlformats.org/' +
      'package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.' +
      'org/officeDocument/2006/relationships/officeDocument" ' +
      'Target="xl/workbook.xml"/></Relationships>';

    var workbookRels =
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' +
      '<Relationships xmlns="http://schemas.openxmlformats.org/' +
      'package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.' +
      'org/officeDocument/2006/relationships/worksheet" ' +
      'Target="worksheets/sheet1.xml"/>' +
      '<Relationship Id="rId2" Type="http://schemas.openxmlformats.' +
      'org/officeDocument/2006/relationships/styles" ' +
      'Target="styles.xml"/></Relationships>';

    return zipStored([
      { name: "[Content_Types].xml", data: contentTypes },
      { name: "_rels/.rels", data: rootRels },
      { name: "xl/workbook.xml", data: workbook },
      { name: "xl/_rels/workbook.xml.rels", data: workbookRels },
      { name: "xl/worksheets/sheet1.xml", data: sheet },
      { name: "xl/styles.xml", data: styles },
    ], opts && opts.date);
  }

  return {
    buildVaultXlsx: buildVaultXlsx,
    xmlText: xmlText,
    looksLikeFormula: looksLikeFormula,
    crc32: crc32,
    MAX_CELL_CHARS: MAX_CELL_CHARS,
  };
});
