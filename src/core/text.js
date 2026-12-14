/*
 * text.js — 文本 / 传输编码：URL、HTML 实体、Unicode 转义、UTF-7、QP、uuencode、XXencode。
 */
import { strBytes, bytesStr, hexOf, concatBytes, looksLikeText } from "./util.js";
import { register } from "./registry.js";

/* ---------------- URL ---------------- */
function urlEncode(t, mode, keepAscii) {
  if (mode === "full") {
    let s = "";
    for (const b of strBytes(t)) s += "%" + b.toString(16).toUpperCase().padStart(2, "0");
    return s;
  }
  return encodeURIComponent(t).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

function urlDecode(t, plusIsSpace) {
  let s = t.replace(/\r?\n/g, "");
  if (plusIsSpace) s = s.replace(/\+/g, " ");
  const out = [];
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "%") {
      let hex = s.substr(i + 1, 2);
      if (s[i + 1] === "u" && /^[0-9a-fA-F]{4}$/.test(s.substr(i + 2, 4))) {
        const code = parseInt(s.substr(i + 2, 4), 16);
        const bytes = strBytes(String.fromCharCode(code));
        out.push(...bytes); i += 5; continue;
      }
      if (/^[0-9a-fA-F]{2}$/.test(hex)) { out.push(parseInt(hex, 16)); i += 2; continue; }
    }
    out.push(...strBytes(s[i]));
  }
  return bytesStr(Uint8Array.from(out));
}

register({
  id: "url",
  cat: "text",
  name: "URL 编码 / 解码",
  desc: "百分号编码。全字节模式把每个字节都转 %XX（最贴近 CTF 题面），解码兼容 %uXXXX 与 + 号。",
  tags: ["hot"],
  params: [
    { key: "mode", label: "编码模式", type: "select", default: "component", options: [
      { value: "component", label: "按字符（保留 URL 结构）" },
      { value: "full", label: "全字节 %XX" },
    ] },
    { key: "plus", label: "解码时 + 视为空格", type: "bool", default: true },
  ],
  encode: (t, p) => urlEncode(t, p.mode),
  decode: (t, p) => urlDecode(t, p.plus),
  detect(t) {
    const m = t.match(/%[0-9a-fA-F]{2}/g);
    if (!m) return 0;
    const ratio = (m.length * 3) / Math.max(t.trim().length, 1);
    return Math.min(0.4 + ratio, 0.95);
  },
});

/* ---------------- HTML 实体 ---------------- */
const HTML_NAMED = {
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0", copy: "©",
  reg: "®", trade: "™", hellip: "…", mdash: "—", ndash: "–", laquo: "«", raquo: "»",
  ldquo: "“", rdquo: "”", lsquo: "‘", rsquo: "’", middot: "·", times: "×", divide: "÷",
  deg: "°", plusmn: "±", sup2: "²", sup3: "³", frac12: "½", euro: "€", pound: "£",
  yen: "¥", sect: "§", para: "¶", bull: "•", dagger: "†", permil: "‰",
};

function htmlEntityDecode(t) {
  return t.replace(/&#x([0-9a-fA-F]+);?/g, (m, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);?/g, (m, d) => String.fromCodePoint(parseInt(d, 10)))
    .replace(/&([a-zA-Z][a-zA-Z0-9]*);/g, (m, name) => HTML_NAMED[name] !== undefined ? HTML_NAMED[name] : m);
}

function htmlEntityEncode(t, all) {
  let s = "";
  for (const ch of t) {
    const c = ch.codePointAt(0);
    if (all ? c > 126 : c > 0x7e || c < 32) s += `&#${c};`;
    else if (ch === "&") s += "&amp;";
    else if (ch === "<") s += "&lt;";
    else if (ch === ">") s += "&gt;";
    else s += ch;
  }
  return s;
}

register({
  id: "html-entity",
  cat: "text",
  name: "HTML 实体",
  desc: "命名实体与数字实体互转；解码兼容缺分号写法。",
  params: [{ key: "all", label: "编码全部字符", type: "bool", default: false }],
  encode: (t, p) => htmlEntityEncode(t, p.all),
  decode: (t) => htmlEntityDecode(t),
  detect(t) { return /&(#x?[0-9a-fA-F]+|[a-zA-Z]+);/.test(t) ? 0.6 : 0; },
});

/* ---------------- Unicode 转义 ---------------- */
register({
  id: "unicode-escape",
  cat: "text",
  name: "Unicode 转义",
  desc: "\\uXXXX / \\u{XXXXX} / U+XXXX / %uXXXX 多种写法互相转换，解码自动识别四种格式。",
  params: [{ key: "style", label: "编码格式", type: "select", default: "u4", options: [
    { value: "u4", label: "\\uXXXX" }, { value: "ub", label: "\\u{XXXXX}" },
    { value: "uplus", label: "U+XXXX" }, { value: "percent", label: "%uXXXX" },
  ] }],
  encode(t, p) {
    const out = [];
    for (const ch of t) {
      const c = ch.codePointAt(0);
      if (c < 128 && c >= 32 && p.style === "u4" && ch !== "\\") { out.push(ch); continue; }
      const h = c.toString(16).toUpperCase().padStart(4, "0");
      if (p.style === "ub") out.push("\\u{" + h + "}");
      else if (p.style === "uplus") out.push("U+" + h);
      else if (p.style === "percent") out.push("%u" + h);
      else out.push("\\u" + h);
    }
    return out.join("");
  },
  decode(t) {
    return t.replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (m, h) => String.fromCodePoint(parseInt(h, 16)))
      .replace(/\\u([0-9a-fA-F]{4})/g, (m, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/%u([0-9a-fA-F]{4})/g, (m, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/U\+([0-9a-fA-F]{4,6})/g, (m, h) => String.fromCodePoint(parseInt(h, 16)))
      .replace(/\\x([0-9a-fA-F]{2})/g, (m, h) => String.fromCharCode(parseInt(h, 16)));
  },
  detect(t) { return /(\\u[0-9a-fA-F]{4}|%u[0-9a-fA-F]{4}|U\+[0-9a-fA-F]{4,6}|\\u\{)/.test(t) ? 0.85 : 0; },
});

/* ---------------- UTF-7 ---------------- */
const B64S = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function utf7Encode(t) {
  let out = "";
  let buf = [];
  const flush = () => {
    if (!buf.length) return;
    let bits = 0, acc = 0, s = "";
    for (const b of buf) {
      acc = (acc << 8) | b; bits += 8;
      while (bits >= 6) { s += B64S[(acc >>> (bits - 6)) & 63]; bits -= 6; }
    }
    if (bits) s += B64S[(acc << (6 - bits)) & 63];
    out += "+" + s.replace(/=+$/, "") + "-";
    buf = [];
  };
  for (const ch of t) {
    const c = ch.codePointAt(0);
    if (c >= 0x20 && c <= 0x7e) {
      flush();
      out += ch === "+" ? "+-" : ch;
    } else {
      // UTF-16BE 编码单元
      if (c > 0xffff) {
        const v = c - 0x10000;
        const hi = 0xd800 + (v >> 10), lo = 0xdc00 + (v & 0x3ff);
        buf.push(hi >> 8, hi & 255, lo >> 8, lo & 255);
      } else buf.push(c >> 8, c & 255);
    }
  }
  flush();
  return out;
}

function utf7Decode(t) {
  return t.replace(/\+([A-Za-z0-9+/]*)-?/g, (m, body) => {
    if (!body) return "+";
    let bits = 0, acc = 0;
    const bytes = [];
    for (const ch of body) {
      const v = B64S.indexOf(ch);
      if (v < 0) continue;
      acc = (acc << 6) | v; bits += 6;
      if (bits >= 8) { bytes.push((acc >>> (bits - 8)) & 255); bits -= 8; }
    }
    let s = "";
    for (let i = 0; i + 1 < bytes.length; i += 2) s += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
    return s;
  });
}

register({
  id: "utf7",
  cat: "text",
  name: "UTF-7",
  desc: "RFC 2152 UTF-7：非 ASCII 段用 + 开头的修改版 base64 表示，常见于旧邮件与绕过过滤。",
  encode: (t) => utf7Encode(t),
  decode: (t) => utf7Decode(t),
  detect(t) { return /\+[A-Za-z0-9+/]{4,}-/.test(t) || /\+-/.test(t) ? 0.5 : 0; },
});

/* ---------------- Quoted-Printable ---------------- */
function qpEncode(t) {
  const b = strBytes(t);
  let out = "", lineLen = 0;
  const push = (s) => { out += s; lineLen += s.length; };
  for (let i = 0; i < b.length; i++) {
    const c = b[i];
    const isLast = i === b.length - 1;
    let tok;
    if (c === 0x0d && b[i + 1] === 0x0a) { out += "\r\n"; lineLen = 0; i++; continue; }
    if (c === 0x0a) { out += "\r\n"; lineLen = 0; continue; }
    if (c === 0x3d || c === 0x09 || c === 0x20 || c < 32 || c > 126) tok = "=" + c.toString(16).toUpperCase().padStart(2, "0");
    else tok = String.fromCharCode(c);
    if (lineLen + tok.length > 73) { out += "=\r\n"; lineLen = 0; }
    push(tok);
  }
  return out;
}

function qpDecode(t) {
  const s = t.replace(/=\r?\n/g, "");
  const out = [];
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "=" && /^[0-9a-fA-F]{2}$/.test(s.substr(i + 1, 2))) { out.push(parseInt(s.substr(i + 1, 2), 16)); i += 2; }
    else out.push(...strBytes(s[i]));
  }
  return bytesStr(Uint8Array.from(out));
}

register({
  id: "quoted-printable",
  cat: "text",
  name: "Quoted-Printable",
  desc: "MIME QP 编码（=XX 转义 + 软换行），邮件正文与 MIME 头常见。",
  encode: (t) => qpEncode(t),
  decode: (t) => qpDecode(t),
  detect(t) { return /=([0-9A-F]{2})/.test(t) && /=[\r\n]/.test(t) ? 0.5 : 0; },
});

/* ---------------- uuencode ---------------- */
function uuEncode(t, name) {
  const b = strBytes(t);
  const lines = [];
  for (let i = 0; i < b.length; i += 45) {
    const chunk = b.subarray(i, i + 45);
    let line = String.fromCharCode(chunk.length + 32);
    for (let j = 0; j < chunk.length; j += 3) {
      const n = chunk.length - j;
      const b0 = chunk[j], b1 = n > 1 ? chunk[j + 1] : 0, b2 = n > 2 ? chunk[j + 2] : 0;
      line += String.fromCharCode(((b0 >> 2) & 63) + 32);
      line += String.fromCharCode((((b0 & 3) << 4) | (b1 >> 4)) + 32);
      line += String.fromCharCode((((b1 & 15) << 2) | (b2 >> 6)) + 32);
      line += String.fromCharCode((b2 & 63) + 32);
    }
    lines.push(line.replace(/`/g, "`"));
  }
  lines.push("`");
  return `begin 644 ${name || "file.txt"}\n${lines.join("\n")}\nend`;
}

function uuDecode(t) {
  const lines = t.split(/\r?\n/).filter((l) => l.length && !/^begin\s|^end\s*$/.test(l.trim()));
  const out = [];
  for (const raw of lines) {
    const line = raw.replace(/`/g, " ");
    const n = (line.charCodeAt(0) - 32) & 63;
    if (!n) continue;
    const bytes = [];
    for (let i = 1; i < line.length; i += 4) {
      const c = [0, 1, 2, 3].map((k) => ((line.charCodeAt(i + k) || 32) - 32) & 63);
      bytes.push(((c[0] << 2) | (c[1] >> 4)) & 255);
      bytes.push((((c[1] & 15) << 4) | (c[2] >> 2)) & 255);
      bytes.push((((c[2] & 3) << 6) | c[3]) & 255);
    }
    out.push(...bytes.slice(0, n));
  }
  return bytesStr(Uint8Array.from(out));
}

register({
  id: "uuencode",
  cat: "text",
  name: "uuencode / uudecode",
  desc: "Unix 上古编码：行首字符表示本行字节数，数据用 (值+32) 的 4→3 打包。兼容 ` 表示 0。",
  tags: ["hot", "ctf"],
  params: [{ key: "name", label: "begin 行文件名", type: "text", default: "file.txt" }],
  encode: (t, p) => uuEncode(t, p.name),
  decode: (t) => uuDecode(t),
  detect(t) {
    if (/^begin\s+[0-7]{3}\s/m.test(t)) return 0.95;
    const lines = t.split(/\r?\n/).filter((l) => l.trim());
    if (lines.length < 2) return 0;
    const ok = lines.filter((l) => l.split("").every((c) => { const v = c.charCodeAt(0); return v >= 32 && v <= 96; })).length;
    return ok / lines.length > 0.9 ? 0.35 : 0;
  },
});

/* ---------------- XXencode ---------------- */
const XX = "+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

function xxEncode(t, name) {
  const b = strBytes(t);
  const lines = [];
  for (let i = 0; i < b.length; i += 45) {
    const chunk = b.subarray(i, i + 45);
    let line = XX[chunk.length];
    for (let j = 0; j < chunk.length; j += 3) {
      const n = chunk.length - j;
      const b0 = chunk[j], b1 = n > 1 ? chunk[j + 1] : 0, b2 = n > 2 ? chunk[j + 2] : 0;
      line += XX[(b0 >> 2) & 63];
      line += XX[(((b0 & 3) << 4) | (b1 >> 4)) & 63];
      line += XX[(((b1 & 15) << 2) | (b2 >> 6)) & 63];
      line += XX[b2 & 63];
    }
    lines.push(line);
  }
  lines.push("+");
  return `begin 644 ${name || "file.txt"}\n${lines.join("\n")}\nend`;
}

function xxDecode(t) {
  const lines = t.split(/\r?\n/).filter((l) => l.length && !/^begin\s|^end\s*$/.test(l.trim()));
  const out = [];
  for (const line of lines) {
    const n = XX.indexOf(line[0]);
    if (n <= 0) continue;
    const bytes = [];
    for (let i = 1; i < line.length; i += 4) {
      const c = [0, 1, 2, 3].map((k) => Math.max(0, XX.indexOf(line[i + k] || "+")));
      bytes.push(((c[0] << 2) | (c[1] >> 4)) & 255);
      bytes.push((((c[1] & 15) << 4) | (c[2] >> 2)) & 255);
      bytes.push((((c[2] & 3) << 6) | c[3]) & 255);
    }
    out.push(...bytes.slice(0, n));
  }
  return bytesStr(Uint8Array.from(out));
}

register({
  id: "xxencode",
  cat: "text",
  name: "XXencode / XXdecode",
  desc: "与 uuencode 同打包算法、换 64 字符表（+-0-9A-Za-z），行首同样是长度索引。",
  tags: ["hot", "ctf"],
  encode: (t, p) => xxEncode(t, p.name),
  decode: (t) => xxDecode(t),
  detect(t) {
    const lines = t.split(/\r?\n/).filter((l) => l.trim() && !/^begin|^end/.test(l.trim()));
    if (lines.length < 2) return 0;
    const ok = lines.filter((l) => [...l].every((c) => XX.includes(c))).length;
    if (ok / lines.length < 0.95) return 0;
    return /[+\-]/.test(t) && /[a-z]/.test(t) ? 0.4 : 0;
  },
});

/* ---------------- 文本 → 其他表示 ---------------- */
register({
  id: "text-binary",
  cat: "text",
  name: "文本 ↔ 二进制串",
  desc: "每个字节转 8 位 01 串（可设每字节分隔），反向自动忽略非 01 字符。",
  params: [
    { key: "sep", label: "字节分隔", type: "text", default: " " },
    { key: "msb", label: "高位在前", type: "bool", default: true },
  ],
  encode(t, p) {
    const out = [];
    for (const b of strBytes(t)) {
      let s = "";
      for (let i = 0; i < 8; i++) s += (b >> (p.msb ? 7 - i : i)) & 1;
      out.push(s);
    }
    return out.join(p.sep);
  },
  decode(t, p) {
    const bits = t.replace(/[^01]/g, "").split("").map(Number);
    const out = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) {
      let v = 0;
      for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + (p.msb ? j : 7 - j)];
      out.push(v);
    }
    return bytesStr(Uint8Array.from(out));
  },
  detect(t) {
    const s = t.replace(/[\s,]/g, "");
    return s.length > 24 && /^[01]+$/.test(s) ? 0.6 : 0;
  },
});

register({
  id: "text-utf16",
  cat: "text",
  name: "编码嗅探（UTF-8/GBK/UTF-16）",
  desc: "把字节按多种编码解码并给出可读性评分，用于判断一段十六进制/文件到底是哪种编码。",
  params: [{ key: "hex", label: "输入是十六进制", type: "bool", default: false }],
  run(t, p) {
    let bytes;
    if (p.hex) bytes = Uint8Array.from(t.replace(/[^0-9a-fA-F]/g, "").match(/.{1,2}/g).map((h) => parseInt(h, 16)));
    else bytes = strBytes(t);
    const encs = ["utf-8", "gbk", "utf-16le", "utf-16be", "big5", "shift_jis"];
    const rows = [];
    for (const e of encs) {
      let s = "", score = 0;
      try {
        s = new TextDecoder(e, { fatal: false }).decode(bytes);
        score = [...s].filter((c) => { const v = c.codePointAt(0); return v === 9 || v === 10 || (v >= 32 && v !== 0xfffd); }).length / Math.max([...s].length, 1);
      } catch (err) { s = "（浏览器不支持该编码）"; }
      rows.push(`${e.padEnd(10)} 可读率 ${(score * 100).toFixed(1)}%  ${s.slice(0, 120).replace(/\n/g, "\\n")}`);
    }
    return rows.join("\n");
  },
});
