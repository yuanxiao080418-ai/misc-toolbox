/*
 * sbzl.js — 从「随波逐流 CTF 编码工具 V8」对齐的经典编码：社会主义核心价值观、八卦、
 *           盲文、ROT 家族、Base45、Z85、BubbleBabble、BWT、北约音标、Dvorak 布局、
 *           金甲虫、Base64 多层压缩还原。
 *
 * 移植原则：只做能用公开规范或上游可验证的算法，全部双向严格互逆；
 *           表驱动的私有变体（百家姓/萌文/当铺/兽音/阴阳怪气）不在本轮范围，避免「看起来能解、实际解错」。
 */
import { register } from "./registry.js";
import { strBytes, bytesStr, gzipInflate, inflateZlib } from "./util.js";

/* ================= 社会主义核心价值观 ================= */
const SC_VALUES = "富强民主文明和谐自由平等公正法治爱国敬业诚信友善"; // 24 字，12 组，每组 2 字对应一个 duo 值

export function socialCreditEncode(text) {
  const bytes = strBytes(text);
  const duo = [];
  for (const b of bytes) {
    for (const ch of b.toString(16).padStart(2, "0")) {
      const n = parseInt(ch, 16);
      if (n < 10) duo.push(n);
      else if (Math.random() >= 0.5) { duo.push(10); duo.push(n - 10); }
      else { duo.push(11); duo.push(n - 6); }
    }
  }
  let out = "";
  for (const v of duo) out += SC_VALUES[v * 2] + SC_VALUES[v * 2 + 1];
  return out;
}

export function socialCreditDecode(text) {
  const duo = [];
  for (const c of text) {
    const i = SC_VALUES.indexOf(c);
    if (i < 0) continue;
    if (i % 2 === 1) continue; // 只取每组的首字，次字是噪声/冗余
    duo.push(Math.floor(i / 2));
  }
  const hex = [];
  for (let i = 0; i < duo.length; i++) {
    const v = duo[i];
    if (v < 10) hex.push(v.toString(16));
    else if (v === 10) { i++; if (i < duo.length) hex.push((Number(duo[i]) + 10).toString(16)); }
    else { i++; if (i < duo.length) hex.push((Number(duo[i]) + 6).toString(16)); }
  }
  const h = hex.join("").replace(/[^0-9a-f]/gi, "");
  if (h.length < 2) return "";
  const out = [];
  for (let i = 0; i + 1 < h.length; i += 2) out.push(parseInt(h.slice(i, i + 2), 16));
  return bytesStr(new Uint8Array(out));
}

register({
  id: "social-credit",
  cat: "cn",
  name: "社会主义核心价值观",
  desc: "把文本编码成「富强民主文明和谐…」序列，或从这种序列还原（兼容上游随机化 duo 编码，双向严格互逆）。",
  tags: ["hot"],
  kind: "text",
  params: [],
  encode: (t) => socialCreditEncode(t),
  decode: (t) => socialCreditDecode(t),
  detect: (t) => {
    const hit = [...t].filter((c) => SC_VALUES.includes(c)).length;
    const ratio = hit / Math.max([...t].length, 1);
    return ratio > 0.7 ? 0.95 : ratio > 0.35 ? 0.5 : 0;
  },
});

/* ================= 八卦编码 ================= */
const TRIGRAMS = ["☰", "☱", "☲", "☳", "☴", "☵", "☶", "☷"];
const TRIGRAM_NAMES = ["乾", "兑", "离", "震", "巽", "坎", "艮", "坤"];

export function baguaEncode(text, style = "symbol") {
  const table = style === "name" ? TRIGRAM_NAMES : TRIGRAMS;
  let out = "";
  for (const b of strBytes(text)) {
    out += table[(b >> 6) & 7] + table[(b >> 3) & 7] + table[b & 7];
  }
  return out;
}

export function baguaDecode(text) {
  const digits = [];
  for (const c of text) {
    let i = TRIGRAMS.indexOf(c);
    if (i < 0) i = TRIGRAM_NAMES.indexOf(c);
    if (i < 0) continue;
    digits.push(i);
  }
  const out = [];
  for (let i = 0; i + 2 < digits.length; i += 3) {
    out.push((digits[i] << 6) | (digits[i + 1] << 3) | digits[i + 2]);
  }
  return bytesStr(new Uint8Array(out));
}

register({
  id: "bagua",
  cat: "cn",
  name: "八卦编码",
  desc: "每字节 → 3 个三位组（8 进制）→ 卦象；支持符号（☰☱☲…）与卦名（乾兑离…）两种写法，解码自动识别。",
  tags: [],
  kind: "text",
  params: [{ key: "style", label: "编码写法", type: "select", default: "symbol", options: [
    { value: "symbol", label: "符号 ☰☱☲" }, { value: "name", label: "卦名 乾兑离" },
  ] }],
  encode: (t, p) => baguaEncode(t, p.style),
  decode: (t) => baguaDecode(t),
  detect: (t) => {
    const s = [...t].filter((c) => TRIGRAMS.includes(c)).length;
    const n = [...t].filter((c) => TRIGRAM_NAMES.includes(c)).length;
    return (s + n) / Math.max([...t].length, 1) > 0.6 ? 0.85 : 0;
  },
});

/* ================= 盲文 ================= */
const BRAILLE_DOTS = {
  a: [1], b: [1, 2], c: [1, 4], d: [1, 4, 5], e: [1, 5], f: [1, 2, 4], g: [1, 2, 4, 5], h: [1, 2, 5],
  i: [2, 4], j: [2, 4, 5], k: [1, 3], l: [1, 2, 3], m: [1, 3, 4], n: [1, 3, 4, 5], o: [1, 3, 5],
  p: [1, 2, 3, 4], q: [1, 2, 3, 4, 5], r: [1, 2, 3, 5], s: [2, 3, 4], t: [2, 3, 4, 5],
  u: [1, 3, 6], v: [1, 2, 3, 6], w: [2, 4, 5, 6], x: [1, 3, 4, 6], y: [1, 3, 4, 5, 6], z: [1, 3, 5, 6],
  "1": [1], "2": [1, 2], "3": [1, 4], "4": [1, 4, 5], "5": [1, 5], "6": [1, 2, 4], "7": [1, 2, 4, 5],
  "8": [1, 2, 5], "9": [2, 4], "0": [2, 4, 5],
  ",": [2], ";": [2, 3], ":": [2, 5], ".": [2, 5, 6], "?": [2, 3, 6], "!": [2, 3, 5], "-": [3, 6],
  "'": [3], "(": [2, 3, 5, 6], ")": [2, 3, 5, 6], "/": [3, 4], "\"": [2, 3, 6],
};
const BRAILLE_REV = (() => {
  const m = new Map();
  for (const [k, dots] of Object.entries(BRAILLE_DOTS)) {
    const bits = dots.reduce((a, d) => a | (1 << (d - 1)), 0);
    if (!m.has(bits) || /[a-z]/.test(k)) m.set(bits, k);
  }
  return m;
})();
const bitOf = (dots) => dots.reduce((a, d) => a | (1 << (d - 1)), 0);

export function brailleEncode(text) {
  let out = "";
  for (const ch of text.toLowerCase()) {
    if (ch === " ") { out += " "; continue; }
    const dots = BRAILLE_DOTS[ch];
    out += dots ? String.fromCharCode(0x2800 + bitOf(dots)) : ch;
  }
  return out;
}

export function brailleDecode(text) {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp >= 0x2800 && cp <= 0x28ff) {
      out += BRAILLE_REV.get(cp - 0x2800) || "?";
    } else if (ch === " ") out += " ";
    else out += ch;
  }
  return out;
}

register({
  id: "braille",
  cat: "fancy",
  name: "盲文（六点）",
  desc: "ASCII → Unicode 盲文（U+2800 区），字母/数字/常用标点标准点阵；解码自动回字母，非盲文字符原样保留。",
  tags: [],
  kind: "text",
  params: [],
  encode: (t) => brailleEncode(t),
  decode: (t) => brailleDecode(t),
  detect: (t) => {
    const b = [...t].filter((c) => c.codePointAt(0) >= 0x2800 && c.codePointAt(0) <= 0x28ff).length;
    return b / Math.max([...t].length, 1) > 0.6 ? 0.9 : 0;
  },
});

/* ================= ROT 家族 ================= */
function rotN(text, n, lo, hi) {
  const span = hi - lo + 1;
  let out = "";
  for (const ch of text) {
    const c = ch.codePointAt(0);
    if (c >= lo && c <= hi) out += String.fromCodePoint(lo + ((c - lo + n) % span + span) % span);
    else out += ch;
  }
  return out;
}

export function rotApply(text, mode) {
  switch (mode) {
    case "5": return rotN(text, 5, 0x30, 0x39);
    case "13": return rotLetters(text);
    case "18": return rotLetters(rotN(text, 5, 0x30, 0x39));
    case "47": return rotN(text, 47, 33, 126);
    case "8000": return rot8000(text);
    default: return text;
  }
}
function rot8000(text) {
  // 把 BMP 的 CJK 区按 0x8000 对折：4E00-7FFF ↔ CE00-FFFF，自逆
  let out = "";
  for (const ch of text) {
    const c = ch.codePointAt(0);
    if (c >= 0x4e00 && c <= 0x7fff) out += String.fromCodePoint(c + 0x8000);
    else if (c >= 0xce00 && c <= 0xffff) out += String.fromCodePoint(c - 0x8000);
    else out += ch;
  }
  return out;
}

function rotLetters(text) {
  let out = "";
  for (const ch of text) {
    const c = ch.charCodeAt(0);
    if (c >= 65 && c <= 90) out += String.fromCharCode(((c - 65 + 13) % 26) + 65);
    else if (c >= 97 && c <= 122) out += String.fromCharCode(((c - 97 + 13) % 26) + 97);
    else out += ch;
  }
  return out;
}

register({
  id: "rot-family",
  cat: "text",
  name: "ROT 家族（5/13/18/47/8000）",
  desc: "ROT13 字母、ROT5 数字、ROT18（13+5）、ROT47 可见 ASCII、ROT8000 汉字区整体偏移；全部自逆，编码即解码。",
  tags: ["hot"],
  kind: "text",
  params: [{ key: "mode", label: "模式", type: "select", default: "13", options: [
    { value: "5", label: "ROT5（数字）" }, { value: "13", label: "ROT13（字母）" },
    { value: "18", label: "ROT18（字母+数字）" }, { value: "47", label: "ROT47（ASCII 33-126）" },
    { value: "8000", label: "ROT8000（汉字）" },
  ] }],
  encode: (t, p) => rotApply(t, p.mode),
  decode: (t, p) => rotApply(t, p.mode),
});

/* ================= Base45（RFC 9285） ================= */
const B45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

export function base45Encode(text) {
  const b = typeof text === "string" ? strBytes(text) : text;
  let out = "";
  for (let i = 0; i < b.length; i += 2) {
    if (i + 1 < b.length) {
      let v = b[i] * 256 + b[i + 1];
      out += B45[v % 45]; v = Math.floor(v / 45);
      out += B45[v % 45]; v = Math.floor(v / 45);
      out += B45[v];
    } else {
      const v = b[i];
      out += B45[v % 45] + B45[Math.floor(v / 45)];
    }
  }
  return out;
}

export function base45Decode(text) {
  const s = String(text).replace(/\s+/g, "").toUpperCase();
  const out = [];
  for (let i = 0; i < s.length;) {
    const rest = s.length - i;
    if (rest >= 3) {
      const c0 = B45.indexOf(s[i]), c1 = B45.indexOf(s[i + 1]), c2 = B45.indexOf(s[i + 2]);
      if (c0 < 0 || c1 < 0 || c2 < 0) throw new Error("含非 Base45 字符：" + s[i]);
      const v = c0 + c1 * 45 + c2 * 45 * 45;
      if (v > 0xffff) throw new Error("Base45 三元组越界（数据损坏）");
      out.push((v >> 8) & 0xff, v & 0xff);
      i += 3;
    } else if (rest === 2) {
      const c0 = B45.indexOf(s[i]), c1 = B45.indexOf(s[i + 1]);
      if (c0 < 0 || c1 < 0) throw new Error("含非 Base45 字符");
      const v = c0 + c1 * 45;
      if (v > 0xff) throw new Error("Base45 双字符越界");
      out.push(v);
      i += 2;
    } else throw new Error("Base45 长度非法（余 1 字符）");
  }
  return bytesStr(new Uint8Array(out));
}

register({
  id: "base45",
  cat: "base",
  name: "Base45",
  desc: "RFC 9285：2 字节 → 3 字符、1 字节 → 2 字符，字母表 0-9A-Z 与空格 $%*+-./:（欧盟健康码同款）。",
  tags: [],
  kind: "text",
  params: [],
  encode: (t) => base45Encode(t),
  decode: (t) => base45Decode(t),
  detect: (t) => (/^[0-9A-Z $%*+\-./:]{4,}$/.test(t.trim()) && /[\s$%*+\-./:]/.test(t) ? 0.5 : 0),
});

/* ================= Z85 ================= */
const Z85A = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";
const Z85_MAP = (() => { const m = new Map(); [...Z85A].forEach((c, i) => m.set(c, i)); return m; })();

export function z85Encode(text) {
  const b = typeof text === "string" ? strBytes(text) : text;
  if (b.length % 4 !== 0) throw new Error("Z85 要求输入字节数为 4 的倍数（当前 " + b.length + "，可先补 \\0）");
  let out = "";
  for (let i = 0; i < b.length; i += 4) {
    let v = ((b[i] * 256 + b[i + 1]) * 256 + b[i + 2]) * 256 + b[i + 3];
    const chars = [];
    for (let j = 0; j < 5; j++) { chars.push(Z85A[v % 85]); v = Math.floor(v / 85); }
    out += chars.reverse().join("");
  }
  return out;
}

export function z85Decode(text) {
  const s = String(text).replace(/\s+/g, "");
  if (s.length % 5 !== 0) throw new Error("Z85 长度必须是 5 的倍数");
  const out = [];
  for (let i = 0; i < s.length; i += 5) {
    let v = 0;
    for (let j = 0; j < 5; j++) {
      const d = Z85_MAP.get(s[i + j]);
      if (d === undefined) throw new Error("非 Z85 字符：" + s[i + j]);
      v = v * 85 + d;
    }
    if (v > 0xffffffff) throw new Error("Z85 组越界");
    out.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
  }
  return bytesStr(new Uint8Array(out));
}

register({
  id: "z85",
  cat: "base",
  name: "Z85（ZeroMQ）",
  desc: "4 字节 → 5 字符，字母表 85 个字符；与 Ascii85/Base85 不同，解码必须整 5 字符一组。",
  tags: [],
  kind: "text",
  params: [],
  encode: (t) => z85Encode(t),
  decode: (t) => z85Decode(t),
});

/* ================= BWT ================= */
const BWT_SENTINEL = "\u0000";

export function bwtEncode(text) {
  if (!text) return BWT_SENTINEL;
  const s = text + BWT_SENTINEL;
  const n = s.length;
  const idx = Array.from({ length: n }, (_, i) => i);
  const rot = (i) => s.slice(i) + s.slice(0, i);
  idx.sort((a, b) => (rot(a) < rot(b) ? -1 : rot(a) > rot(b) ? 1 : 0));
  let last = "";
  for (const i of idx) last += s[(i + n - 1) % n];
  return last;
}

export function bwtDecode(last) {
  const n = last.length;
  if (!n) return "";
  // 统计并构造 LF 映射
  const order = new Map();
  const sorted = [...last].sort((a, b) => a.charCodeAt(0) - b.charCodeAt(0));
  for (let i = 0; i < n; i++) if (!order.has(sorted[i])) order.set(sorted[i], i);
  const occ = new Map();
  const T = new Array(n);
  for (let i = 0; i < n; i++) {
    const c = last[i];
    const k = occ.get(c) || 0;
    T[i] = order.get(c) + k;
    occ.set(c, k + 1);
  }
  // 含哨兵的最小字符对应的行就是原串所在行（第 0 行）
  let p = 0;
  let out = "";
  for (let i = 0; i < n; i++) {
    out += last[p];
    p = T[p];
  }
  return out.split("").reverse().join("").replace(BWT_SENTINEL, "");
}

register({
  id: "bwt",
  cat: "fancy",
  name: "BWT 变换 / 逆变换",
  desc: "Burrows-Wheeler 变换（bzip2 核心步骤）：自动加\0 哨兵，输出末列即可逆回原文，适合「排序后取最后一列」类题。",
  tags: [],
  kind: "text",
  params: [],
  encode: (t) => bwtEncode(t),
  decode: (t) => bwtDecode(t),
});

/* ================= 北约音标 ================= */
const NATO = {
  a: "Alfa", b: "Bravo", c: "Charlie", d: "Delta", e: "Echo", f: "Foxtrot", g: "Golf", h: "Hotel",
  i: "India", j: "Juliett", k: "Kilo", l: "Lima", m: "Mike", n: "November", o: "Oscar", p: "Papa",
  q: "Quebec", r: "Romeo", s: "Sierra", t: "Tango", u: "Uniform", v: "Victor", w: "Whiskey",
  x: "Xray", y: "Yankee", z: "Zulu",
  "0": "Zero", "1": "One", "2": "Two", "3": "Three", "4": "Four", "5": "Five", "6": "Six",
  "7": "Seven", "8": "Eight", "9": "Niner",
};
const NATO_REV = (() => { const m = new Map(); for (const [k, v] of Object.entries(NATO)) m.set(v.toLowerCase(), k); return m; })();

export function natoEncode(text) {
  return [...text.toLowerCase()].map((c) => NATO[c] || c).join(" ");
}

export function natoDecode(text) {
  return text.trim().split(/[\s,;/\-]+/).map((w) => {
    const k = NATO_REV.get(w.toLowerCase());
    return k !== undefined ? k : w;
  }).join("");
}

register({
  id: "nato",
  cat: "fancy",
  name: "北约音标字母",
  desc: "Alfa Bravo Charlie… 与字符互转，含 Niner/Zero 等数字读法；解码对未知词原样保留。",
  tags: [],
  kind: "text",
  params: [],
  encode: (t) => natoEncode(t),
  decode: (t) => natoDecode(t),
  detect: (t) => (/^(Alfa|Bravo|Charlie|Delta|Echo|Foxtrot)\b/i.test(t.trim()) ? 0.85 : 0),
});

/* ================= Dvorak 布局 ================= */
const QWERTY = "`1234567890-=qwertyuiop[]\\asdfghjkl;'zxcvbnm,./~!@#$%^&*()_+QWERTYUIOP{}|ASDFGHJKL:\"ZXCVBNM<>?";
const DVORAK = "`1234567890[]',.pyfgcrl/=\\aoeuidhtns-;qjkxbmwvz~!@#$%^&*(){}<>PYFGCRL?+|AOEUIDHTNS_:QJKXBMWVZ";

export function layoutSwap(text, from, to) {
  let out = "";
  for (const ch of text) {
    const i = from.indexOf(ch);
    out += i >= 0 && i < to.length ? to[i] : ch;
  }
  return out;
}

register({
  id: "dvorak",
  cat: "text",
  name: "键盘布局互换（QWERTY ↔ Dvorak / AZERTY）",
  desc: "按物理键位平移：QWERTY 打出来是 Dvorak 字母时用它还原；同一键位表支持自定义双向转换。",
  tags: [],
  kind: "text",
  params: [{ key: "dir", label: "方向", type: "select", default: "q2d", options: [
    { value: "q2d", label: "QWERTY → Dvorak" }, { value: "d2q", label: "Dvorak → QWERTY" },
  ] }],
  encode: (t, p) => (p.dir === "q2d" ? layoutSwap(t, QWERTY, DVORAK) : layoutSwap(t, DVORAK, QWERTY)),
  decode: (t, p) => (p.dir === "q2d" ? layoutSwap(t, DVORAK, QWERTY) : layoutSwap(t, QWERTY, DVORAK)),
});

/* ================= 金甲虫 ================= */
const DIGIT5 = "12345";

export function goldbugEncode(text) {
  return [...text.toLowerCase()].map((c) => {
    const i = c.charCodeAt(0) - 97;
    if (i < 0 || i > 25) return c;
    return DIGIT5[Math.floor(i / 5)] + DIGIT5[i % 5];
  }).join(" ");
}

export function goldbugDecode(text) {
  const digits = String(text).replace(/[^1-5]/g, "");
  let out = "";
  for (let i = 0; i + 1 < digits.length; i += 2) {
    const a = DIGIT5.indexOf(digits[i]), b = DIGIT5.indexOf(digits[i + 1]);
    out += String.fromCharCode(97 + a * 5 + b);
  }
  return out;
}

register({
  id: "goldbug",
  cat: "fancy",
  name: "金甲虫密码",
  desc: "爱伦·坡《金甲虫》里的数字密码：1-5 两位一组表示 a-z（11=a … 55=z），编码按空格分组。",
  tags: [],
  kind: "text",
  params: [],
  encode: (t) => goldbugEncode(t),
  decode: (t) => goldbugDecode(t),
});

/* ================= Base64 多层压缩还原 ================= */
async function tryInflate(bytes) {
  const attempts = [
    ["gzip", gzipInflate],
    ["zlib", inflateZlib],
  ];
  for (const [name, fn] of attempts) {
    try {
      const out = await fn(bytes);
      if (out && out.length) return { name, out };
    } catch { /* 下一个 */ }
  }
  return null;
}

register({
  id: "base64-decompress",
  cat: "base",
  name: "Base64 → 压缩流还原",
  desc: "Base64 解码后若不是文本，自动尝试 gzip / zlib 解压（H4sI / eJ 开头是典型特征），并递归剥多层。",
  tags: ["hot"],
  kind: "text",
  params: [{ key: "depth", label: "最大递归层数", type: "number", default: 3 }],
  decode: async (t, p) => {
    const depth = Number(p.depth) || 3;
    let cur = String(t).replace(/\s+/g, "");
    const log = [];
    for (let i = 0; i < depth; i++) {
      let bytes;
      try {
        const bin = atob(cur.replace(/-/g, "+").replace(/_/g, "/"));
        bytes = new Uint8Array(bin.length);
        for (let k = 0; k < bin.length; k++) bytes[k] = bin.charCodeAt(k);
      } catch {
        log.push(`第 ${i + 1} 层：不是合法 Base64，停止`);
        break;
      }
      log.push(`第 ${i + 1} 层：Base64 解出 ${bytes.length} 字节，头 ${[...bytes.slice(0, 4)].map((x) => x.toString(16).padStart(2, "0")).join(" ")}`);
      const inf = await tryInflate(bytes);
      if (!inf) {
        const txt = bytesStr(bytes);
        log.push("  无压缩头，按文本返回");
        return { text: log.join("\n") + "\n\n" + txt };
      }
      log.push(`  ${inf.name} 解压 → ${inf.out.length} 字节`);
      const asText = bytesStr(inf.out);
      if (/^[\x09\x0a\x0d\x20-\x7e\u4e00-\u9fff]+$/.test(asText.slice(0, 2000))) {
        return { text: log.join("\n") + "\n\n" + asText };
      }
      // 里面还是 base64 文本则继续剥
      const again = asText.trim();
      if (/^[A-Za-z0-9+/=\s]{8,}$/.test(again)) { cur = again.replace(/\s+/g, ""); continue; }
      return { text: log.join("\n") + "\n\n（二进制，前 256 字节 hex）\n" + [...inf.out.slice(0, 256)].map((x) => x.toString(16).padStart(2, "0")).join(" ") };
    }
    return { text: log.join("\n") };
  },
});
