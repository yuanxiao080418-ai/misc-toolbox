/*
 * base.js — Base 家族（16 / 32 / 32hex / 36 / 58 / 62 / 64 / 85 / 91 / 自定义字母表）
 * 全部纯函数，无 DOM。参考：RFC 4648 / RFC 1924 / base91 (Joachim Henke)。
 */
import {
  strBytes, bytesStr, base64Of, bytesFromBase64, hexOf, parseHex,
  encodeBaseBig, decodeBaseBig, concatBytes, crc32, crc32Hex, looksLikeText,
} from "./util.js";
import { register } from "./registry.js";

/* ---------------- 字符表 ---------------- */
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B32HEX = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
const B32CROCK = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const B91 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~\"";
const B85 = (() => { let s = ""; for (let i = 33; i <= 117; i++) s += String.fromCharCode(i); return s; })();

/* ---------------- 通用 2^n 打包（base32 系） ---------------- */
function packBits(bytes, bitsPerChar, alphabet, padTo) {
  let out = "", value = 0, bits = 0;
  for (const b of bytes) {
    value = (value << 8) | b; bits += 8;
    while (bits >= bitsPerChar) {
      out += alphabet[(value >>> (bits - bitsPerChar)) & ((1 << bitsPerChar) - 1)];
      bits -= bitsPerChar;
    }
  }
  if (bits > 0) out += alphabet[(value << (bitsPerChar - bits)) & ((1 << bitsPerChar) - 1)];
  if (padTo) while (out.length % padTo) out += "=";
  return out;
}

function unpackBits(str, bitsPerChar, alphabet) {
  const idx = new Map([...alphabet].map((c, i) => [c, i]));
  const out = [];
  let value = 0, bits = 0;
  for (const ch of str.replace(/=+$/, "").toUpperCase()) {
    const v = idx.get(ch);
    if (v === undefined) continue;
    value = (value << bitsPerChar) | v; bits += bitsPerChar;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return Uint8Array.from(out);
}

/* ---------------- Base64 自定义字母表 ---------------- */
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function b64Custom(bytes, alphabet, pad = true) {
  let out = "", value = 0, bits = 0;
  for (const b of bytes) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 6) { out += alphabet[(value >>> (bits - 6)) & 63]; bits -= 6; }
  }
  if (bits > 0) out += alphabet[(value << (6 - bits)) & 63];
  if (pad) while (out.length % 4) out += "=";
  return out;
}

function b64CustomDecode(str, alphabet) {
  const idx = new Map([...alphabet].map((c, i) => [c, i]));
  const out = [];
  let value = 0, bits = 0;
  for (const ch of str) {
    if (ch === "=" || ch === "\n" || ch === "\r" || ch === " ") continue;
    const v = idx.get(ch);
    if (v === undefined) throw new Error(`字符 "${ch}" 不在自定义字母表内`);
    value = (value << 6) | v; bits += 6;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return Uint8Array.from(out);
}

/* ---------------- Ascii85 ---------------- */
function ascii85Encode(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 4) {
    const chunk = bytes.subarray(i, i + 4);
    const n = chunk.length;
    const v = new Uint8Array(4);
    v.set(chunk);
    let num = ((v[0] << 24) | (v[1] << 16) | (v[2] << 8) | v[3]) >>> 0;
    if (n === 4 && num === 0) { out += "z"; continue; }
    let digits = [];
    for (let k = 0; k < 5; k++) { digits.unshift(num % 85); num = Math.floor(num / 85); }
    if (n === 4) out += digits.map((d) => String.fromCharCode(d + 33)).join("");
    else out += digits.slice(0, n + 1).map((d) => String.fromCharCode(d + 33)).join("");
  }
  return out;
}

function ascii85Decode(str) {
  let s = str.replace(/<~/g, "").replace(/~>/g, "").replace(/\s+/g, "");
  const out = [];
  let i = 0;
  while (i < s.length) {
    if (s[i] === "z") { out.push(0, 0, 0, 0); i++; continue; }
    const grp = s.substring(i, i + 5);
    i += 5;
    const n = grp.length;
    let num = 0;
    for (let k = 0; k < 5; k++) {
      const c = k < n ? grp.charCodeAt(k) - 33 : 84;
      if (c < 0 || c > 84) throw new Error("非 Ascii85 字符：" + grp[k]);
      num = num * 85 + c;
    }
    const b = [(num >>> 24) & 255, (num >>> 16) & 255, (num >>> 8) & 255, num & 255];
    out.push(...b.slice(0, n === 5 ? 4 : n - 1));
  }
  return Uint8Array.from(out);
}

/* ---------------- Base91 ---------------- */
function base91Encode(bytes) {
  let out = "", b = 0, n = 0;
  for (const byte of bytes) {
    b |= byte << n; n += 8;
    if (n > 13) {
      let v = b & 8191;
      if (v > 88) { b >>= 13; n -= 13; }
      else { v = b & 16383; b >>= 14; n -= 14; }
      out += B91[v % 91] + B91[Math.floor(v / 91)];
    }
  }
  if (n) {
    out += B91[b % 91];
    if (n > 7 || b > 90) out += B91[Math.floor(b / 91)];
  }
  return out;
}

function base91Decode(str) {
  const out = [];
  let b = 0, n = 0, v = -1;
  for (const ch of str.replace(/\s+/g, "")) {
    const c = B91.indexOf(ch);
    if (c < 0) continue;
    if (v < 0) { v = c; continue; }
    v += c * 91;
    b |= v << n;
    n += (v & 8191) > 88 ? 13 : 14;
    while (n > 7) { out.push(b & 255); b >>= 8; n -= 8; }
    v = -1;
  }
  if (v >= 0) out.push((b | (v << n)) & 255);
  return Uint8Array.from(out);
}

/* ---------------- Base100（表情编码） ---------------- */
/*
 * base100 没有唯一官方码表：社区实现均为「100 个符号的十进制两位表」——
 * 每个字节拆成十位 / 个位，各映射一个符号。因此：
 *   1) 识别看「全是符号/emoji、无字母数字、长度约为字节日 2 倍」；
 *   2) 解码必须拿到该题使用的 100 符号表（可粘贴），否则只能给出码表还原建议。
 */
function base100DecodeWithTable(str, table) {
  const chars = [...str.replace(/\s+/g, "")];
  const idx = new Map([...table].map((c, i) => [c, i]));
  const digits = [];
  for (const ch of chars) {
    const v = idx.get(ch);
    if (v === undefined) throw new Error("符号不在给定码表中：" + ch);
    digits.push(v);
  }
  const out = [];
  for (let i = 0; i + 1 < digits.length; i += 2) out.push(digits[i] * 10 + digits[i + 1]);
  return Uint8Array.from(out);
}

function base100EncodeWithTable(bytes, table) {
  let s = "";
  for (const b of bytes) s += table[Math.floor(b / 10)] + table[b % 10];
  return s;
}

/* ---------------- 注册 ---------------- */

register({
  id: "base16",
  cat: "base",
  name: "Base16 / Hex",
  desc: "十六进制字节串，支持 0x、空格、冒号分隔；解码自动忽略非十六进制字符。",
  tags: ["hex", "hot"],
  params: [
    { key: "upper", label: "大写输出", type: "bool", default: false },
    { key: "sep", label: "分隔符", type: "select", default: "", options: [
      { value: "", label: "无" }, { value: " ", label: "空格" }, { value: ":", label: "冒号" },
      { value: "-", label: "连字符" }, { value: "0x", label: "0x 前缀" },
    ] },
  ],
  encode(t, p) {
    const h = hexOf(strBytes(t));
    const s = p.upper ? h.toUpperCase() : h;
    if (!p.sep) return s;
    if (p.sep === "0x") return "0x" + h.match(/.{1,2}/g).join(" 0x");
    return s.match(/.{1,2}/g).join(p.sep);
  },
  decode(t) {
    const b = parseHex(t);
    if (!b.length) throw new Error("没有可解析的十六进制字符");
    return bytesStr(b);
  },
  detect(t) {
    const s = t.trim().replace(/0x/gi, "").replace(/[\s:,|-]/g, "");
    if (!s.length || !/^[0-9a-fA-F]+$/.test(s)) return 0;
    if (s.length % 2) return 0.2;
    // 与 base64 冲突（全 hex 也可能被当成 base64），按长度与可打印率打分
    const b = parseHex(s);
    const ratio = b.length ? [...b].filter((x) => x === 9 || x === 10 || (x >= 32 && x < 127)).length / b.length : 0;
    return ratio > 0.9 ? 0.78 : 0.5;
  },
});

register({
  id: "base32",
  cat: "base",
  name: "Base32",
  desc: "RFC 4648 标准 Base32（A-Z2-7），8 字符一组、= 填充。",
  tags: ["hot"],
  params: [{ key: "pad", label: "= 填充", type: "bool", default: true }],
  encode: (t, p) => packBits(strBytes(t), 5, B32, p.pad ? 8 : 0),
  decode: (t) => bytesStr(unpackBits(t, 5, B32)),
  detect(t) {
    const s = t.trim().replace(/=+$/, "");
    if (!/^[A-Z2-7]+$/i.test(s) || s.length < 8) return 0;
    return t.trim().endsWith("=") || s.length % 8 === 0 ? 0.6 : 0.3;
  },
});

register({
  id: "base32hex",
  cat: "base",
  name: "Base32hex",
  desc: "RFC 4648 扩展十六进制字母表 Base32（0-9A-V），常用于 DNSSEC。",
  params: [{ key: "pad", label: "= 填充", type: "bool", default: true }],
  encode: (t, p) => packBits(strBytes(t), 5, B32HEX, p.pad ? 8 : 0),
  decode: (t) => bytesStr(unpackBits(t, 5, B32HEX)),
});

register({
  id: "base32crockford",
  cat: "base",
  name: "Base32 Crockford",
  desc: "Crockford 变体（去掉 I L O U，避免混淆），无填充。",
  encode: (t) => packBits(strBytes(t), 5, B32CROCK, 0),
  decode: (t) => bytesStr(unpackBits(t.replace(/[ILOilo]/g, (c) => ({ i: "1", l: "1", o: "0" }[c.toLowerCase()])), 5, B32CROCK)),
});

register({
  id: "base36",
  cat: "base",
  name: "Base36（大整数）",
  desc: "把整段字节当作大整数转 36 进制（0-9a-z），与常见在线工具一致。",
  encode: (t) => encodeBaseBig(strBytes(t), "0123456789abcdefghijklmnopqrstuvwxyz"),
  decode: (t) => bytesStr(decodeBaseBig(t.trim().toLowerCase(), "0123456789abcdefghijklmnopqrstuvwxyz")),
});

register({
  id: "base58",
  cat: "base",
  name: "Base58（Bitcoin）",
  desc: "比特币字母表（去 0OIl），大整数编码；支持 Base58Check 校验显示。",
  params: [{ key: "check", label: "显示 Base58Check 校验", type: "bool", default: false }],
  encode(t) {
    const b = strBytes(t);
    let lead = 0;
    while (lead < b.length && b[lead] === 0) lead++;
    return "1".repeat(lead) + encodeBaseBig(b, B58);
  },
  decode(t) { return bytesStr(decodeBaseBig(t.trim(), B58)); },
  detect(t) {
    const s = t.trim();
    if (!/^[1-9A-HJ-NP-Za-km-z]+$/.test(s) || s.length < 10) return 0;
    return /^[13]/.test(s) && s.length >= 26 && s.length <= 35 ? 0.55 : 0.2;
  },
});

register({
  id: "base62",
  cat: "base",
  name: "Base62",
  desc: "0-9A-Za-z 大整数编码，短链接常用。",
  encode: (t) => encodeBaseBig(strBytes(t), B62),
  decode: (t) => bytesStr(decodeBaseBig(t.trim(), B62)),
});

register({
  id: "base64",
  cat: "base",
  name: "Base64",
  desc: "标准 Base64，可切换 URL-safe 字母表、去填充、自定义字母表；解码自动兼容缺失填充。",
  tags: ["hot", "ctf"],
  params: [
    { key: "variant", label: "变体", type: "select", default: "std", options: [
      { value: "std", label: "标准 +/" },
      { value: "url", label: "URL-safe -_" },
      { value: "custom", label: "自定义字母表" },
    ] },
    { key: "alphabet", label: "自定义字母表（64 字符）", type: "text", default: "", placeholder: "留空则用标准表" },
    { key: "pad", label: "= 填充", type: "bool", default: true },
    { key: "line", label: "每行字符数（0=不换行）", type: "number", default: 0 },
  ],
  encode(t, p) {
    let out;
    if (p.variant === "custom" && p.alphabet && [...p.alphabet].length === 64) out = b64Custom(strBytes(t), p.alphabet, p.pad);
    else if (p.variant === "url") out = base64Of(strBytes(t)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, p.pad ? "" : "");
    else { out = base64Of(strBytes(t)); if (!p.pad) out = out.replace(/=+$/, ""); }
    const n = Number(p.line) || 0;
    if (n > 0) out = out.match(new RegExp(".{1," + n + "}", "g")).join("\n");
    return out;
  },
  decode(t, p) {
    if (p.variant === "custom" && p.alphabet && [...p.alphabet].length === 64) return bytesStr(b64CustomDecode(t, p.alphabet));
    const b = bytesFromBase64(t);
    if (!b) throw new Error("Base64 解码失败：含非法字符或长度异常");
    return bytesStr(b);
  },
  detect(t) {
    const s = t.trim().replace(/\s+/g, "");
    if (!s.length || !/^[A-Za-z0-9+/=_-]+$/.test(s)) return 0;
    if (/^[0-9a-fA-F]+$/.test(s) && s.length % 2 === 0) return 0.15; // 更像 hex
    if (s.length < 8) return 0;
    let sc = 0.35;
    if (s.length % 4 === 0) sc += 0.25;
    if (/[=]{1,2}$/.test(s)) sc += 0.25;
    if (/[+/]/.test(s)) sc += 0.1;
    if (/^[A-Za-z0-9+/]+$/.test(s) && s.length % 4 === 0) sc += 0.1;
    return Math.min(sc, 0.92);
  },
});

register({
  id: "base64-stego",
  cat: "base",
  name: "Base64 隐写提取",
  desc: "经典 base64 隐写：把每行尾部填充位（末组空闲比特）里的数据拼回来。按行扫描，自动统计容量。",
  tags: ["stego", "hot"],
  params: [
    { key: "msb", label: "位序", type: "select", default: "msb", options: [
      { value: "msb", label: "高位优先 MSB" }, { value: "lsb", label: "低位优先 LSB" },
    ] },
    { key: "report", label: "附容量统计", type: "bool", default: true },
  ],
  run(t, p) {
    const lines = t.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const bits = [];
    let cap = 0, n1 = 0, n2 = 0, n0 = 0;
    for (const line of lines) {
      const s = line.replace(/[^A-Za-z0-9+/=]/g, "");
      const pad = (s.match(/=+$/) || [""])[0].length;
      const body = s.replace(/=+$/, "");
      if (!body.length) continue;
      if (pad === 0) { n0++; continue; }
      if (pad >= 2) {
        n2++;
        const v = B64.indexOf(body[body.length - 2]);
        if (v < 0) continue;
        const chunk = (v & 0x0f).toString(2).padStart(4, "0");
        for (const c of (p.msb === "lsb" ? chunk.split("").reverse().join("") : chunk)) bits.push(c === "1" ? 1 : 0);
        cap += 4;
      } else {
        n1++;
        const v = B64.indexOf(body[body.length - 1]);
        if (v < 0) continue;
        const chunk = (v & 0x03).toString(2).padStart(2, "0");
        for (const c of (p.msb === "lsb" ? chunk.split("").reverse().join("") : chunk)) bits.push(c === "1" ? 1 : 0);
        cap += 2;
      }
    }
    const out = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) {
      let v = 0;
      for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
      out.push(v);
    }
    const bytes = Uint8Array.from(out);
    const text = bytesStr(bytes).replace(/[^\x09\x0a\x0d\x20-\x7e\u4e00-\u9fff\uff00-\uffef]/g, "");
    let report = "";
    if (p.report) {
      report = `\n\n— 统计 —\n行数 ${lines.length}：无填充 ${n0} / 单= ${n1} / 双== ${n2}\n可用比特 ${bits.length} bit = ${(bits.length / 8).toFixed(2)} 字节\n抽出字节 ${bytes.length}（可打印 ${bytes.filter((b) => b === 9 || b === 10 || (b >= 32 && b < 127)).length}）`;
    }
    return (looksLikeText(text) && text.length ? text : `[原始字节 hex]\n${hexOf(bytes, " ")}`) + report;
  },
  detect(t) {
    const lines = t.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 8);
    if (lines.length < 3) return 0;
    let varied = 0, total = 0;
    for (const l of lines) {
      if (!/^[A-Za-z0-9+/]+={0,2}$/.test(l.replace(/[^A-Za-z0-9+/=]/g, ""))) return 0;
      const pad = (l.match(/=+$/) || [""])[0].length;
      total++;
      if (pad > 0) varied++;
    }
    // 多行 base64 且填充长度不一致 → 典型隐写特征
    return varied > 0 && varied < total ? 0.45 : 0;
  },
});

register({
  id: "base85",
  cat: "base",
  name: "Ascii85 / Base85",
  desc: "Adobe Ascii85（含 z 压缩、<~ ~> 包装），Git 二进制补丁同款。",
  params: [{ key: "wrap", label: "加 <~ ~> 包装", type: "bool", default: false }],
  encode(t, p) { const s = ascii85Encode(strBytes(t)); return p.wrap ? "<~" + s + "~>" : s; },
  decode: (t) => bytesStr(ascii85Decode(t)),
  detect(t) {
    const s = t.trim();
    return /^<~[\s\S]*~>$/.test(s) ? 0.9 : 0;
  },
});

register({
  id: "base91",
  cat: "base",
  name: "Base91",
  desc: "base91（Joachim Henke 版），每 13/14 位输出 2 字符，密度高于 Base64。",
  encode: (t) => base91Encode(strBytes(t)),
  decode: (t) => bytesStr(base91Decode(t)),
  detect(t) {
    const s = t.trim();
    if (!/^[A-Za-z0-9!#$%&()*+,./:;<=>?@\[\]^_`{|}~"\\-]+$/.test(s)) return 0;
    if (s.length % 4 === 0) return 0;
    return s.length > 12 ? 0.15 : 0;
  },
});

register({
  id: "baseN-custom",
  cat: "base",
  name: "自定义字母表 Base-N",
  desc: "粘贴任意字母表（如题目自造码表、变体 base64、base100 符号表）与密文，按大整数进制还原字节。",
  params: [
    { key: "alphabet", label: "字母表（逐字符）", type: "textarea", default: "", placeholder: "例如 0123456789abcdef" },
    { key: "mode", label: "方向", type: "select", default: "dec", options: [
      { value: "dec", label: "解码" }, { value: "enc", label: "编码" },
    ] },
    { key: "pack", label: "打包方式", type: "select", default: "bigint", options: [
      { value: "bigint", label: "大整数（base58 类）" }, { value: "bits", label: "定长位打包（base64 类）" },
    ] },
  ],
  run(t, p) {
    const alpha = [...(p.alphabet || "").replace(/\s/g, "")];
    if (alpha.length < 2) throw new Error("字母表至少需要 2 个字符");
    const bitsPerChar = Math.floor(Math.log2(alpha.length));
    if (p.mode === "enc") {
      const data = strBytes(t);
      if (p.pack === "bigint") return encodeBaseBig(data, alpha.join(""));
      return packBits(data, bitsPerChar, alpha.join(""), 0);
    }
    const s = t.trim().replace(/\s+/g, "");
    const data = p.pack === "bigint" ? decodeBaseBig(s, alpha.join("")) : unpackBits(s, bitsPerChar, alpha.join(""));
    return bytesStr(data);
  },
});

register({
  id: "base100",
  cat: "base",
  name: "Base100（表情编码）",
  desc: "识别 emoji/符号字母表编码；给出 100 符号表后可按「十位+个位」还原字节。码表各家不同，必须与题目一致。",
  tags: ["ctf", "hot"],
  params: [
    { key: "table", label: "100 符号码表（可留空只识别）", type: "textarea", default: "" },
    { key: "mode", label: "方向", type: "select", default: "dec", options: [
      { value: "dec", label: "解码" }, { value: "enc", label: "编码" },
    ] },
  ],
  run(t, p) {
    const table = [...(p.table || "").replace(/[\s\n]/g, "")];
    if (table.length === 0) {
      const chars = [...t.replace(/\s/g, "")];
      const uniq = new Set(chars);
      const letters = chars.filter((c) => /[A-Za-z0-9]/.test(c)).length;
      const lines = [
        "【识别结果】",
        `字符数 ${chars.length}，不同符号 ${uniq.size}`,
        `字母/数字占比 ${(letters / Math.max(chars.length, 1) * 100).toFixed(1)}%`,
        "",
        letters / Math.max(chars.length, 1) < 0.02
          ? "判定：符号/emoji 字母表编码，中文 CTF 圈通称 Base100（emoji 编码）。"
          : "判定：含大量字母数字，更像 base64/base62，不是 Base100。",
        "",
        "【如何真解】",
        "1) 找到题目所用码表（100 个符号，通常按 0..99 顺序给出）；",
        "2) 粘贴到上方「100 符号码表」，切到解码；",
        "3) 每两个符号 = 一个字节（十位 ×10 + 个位）。",
        "若题目只问「这是什么 base」，答案即 base100。",
      ];
      return lines.join("\n");
    }
    if (table.length !== 100) throw new Error(`码表长度应为 100，当前 ${table.length}`);
    if (p.mode === "enc") return base100EncodeWithTable(strBytes(t), table);
    return bytesStr(base100DecodeWithTable(t, table));
  },
  detect(t) {
    const chars = [...t.replace(/\s/g, "")];
    if (chars.length < 8) return 0;
    const letters = chars.filter((c) => /[A-Za-z0-9]/.test(c)).length;
    const symbols = chars.filter((c) => c.codePointAt(0) > 0x2000).length;
    if (letters / chars.length > 0.05) return 0;
    return symbols / chars.length > 0.9 ? 0.7 : 0;
  },
});

register({
  id: "base64-case-brute",
  cat: "base",
  name: "Base64 大小写爆破",
  desc: "密文大小写被破坏时穷举字母大小写组合（默认上限 16 位，可用关键字过滤）。",
  tags: ["brute"],
  params: [
    { key: "limit", label: "最多穷举位置", type: "number", default: 14 },
    { key: "kw", label: "关键字过滤（正则）", type: "text", default: "flag|ctf|\\{|[\\x20-\\x7e]{8,}" },
  ],
  run(t, p) {
    const s = t.trim().replace(/\s+/g, "");
    if (!/^[A-Za-z0-9+/=]+$/.test(s)) throw new Error("不是合法 base64 字符集");
    const pos = [];
    for (let i = 0; i < s.length; i++) if (/[A-Za-z]/.test(s[i])) pos.push(i);
    if (pos.length > Number(p.limit)) throw new Error(`可翻转位置 ${pos.length} 个，超过上限 ${p.limit}；可调高上限（2^n 增长）`);
    let re = null;
    try { re = new RegExp(p.kw, "i"); } catch { re = null; }
    const arr = s.split("");
    const hits = [];
    const total = 1 << pos.length;
    for (let mask = 0; mask < total; mask++) {
      for (let k = 0; k < pos.length; k++) {
        const i = pos[k];
        const ch = s[i];
        arr[i] = (mask >> k) & 1 ? (ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase()) : ch;
      }
      const cand = arr.join("");
      let dec;
      try { dec = bytesStr(bytesFromBase64(cand)); } catch { continue; }
      if (!/^[\x09\x0a\x0d\x20-\x7e\u4e00-\u9fff]+$/.test(dec)) continue;
      if (re && !re.test(dec)) continue;
      hits.push(cand + "  →  " + dec.slice(0, 200));
      if (hits.length > 40) break;
    }
    return `尝试组合 ${total}，命中 ${hits.length}\n\n` + hits.join("\n");
  },
});
