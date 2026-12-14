/*
 * util.js — 字节 / 编码 / 校验 基础层（零 DOM 依赖，可在 Node 下单测）。
 * 约定：所有 "bytes" 均为 Uint8Array；字符串一律 UTF-8 视作字节流。
 */

/* ---------------- 基础字节工具 ---------------- */

export const te = new TextEncoder();
export const td = new TextDecoder("utf-8", { fatal: false });

export function strBytes(s) { return te.encode(s); }
export function bytesStr(b) { return td.decode(b); }
export function bytesStrLossy(b) { return new TextDecoder("utf-8", { fatal: false }).decode(b); }

export function hexOf(bytes, sep = "") {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
    if (sep && i < bytes.length - 1) s += sep;
  }
  return s;
}

export function parseHex(s) {
  const clean = String(s).replace(/0x/gi, "").replace(/[^0-9a-fA-F]/g, "");
  if (!clean.length) return new Uint8Array(0);
  const pad = clean.length % 2 ? "0" + clean : clean;
  const out = new Uint8Array(pad.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(pad.substr(i * 2, 2), 16);
  return out;
}

export function bytesFromBase64(s) {
  const clean = String(s).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = clean.length % 4 ? clean + "=".repeat(4 - (clean.length % 4)) : clean;
  try {
    const bin = atob(pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch { return null; }
}

export function base64Of(bytes) {
  let bin = "";
  const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
  }
  return btoa(bin);
}

export function base64UrlOf(bytes) {
  return base64Of(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function concatBytes(...arrs) {
  const total = arrs.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}

export function bitsToBytes(bits, msbFirst = true) {
  const out = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < out.length; i++) {
    let v = 0;
    for (let j = 0; j < 8; j++) {
      const b = bits[i * 8 + (msbFirst ? j : 7 - j)] ? 1 : 0;
      v = (v << 1) | b;
    }
    out[i] = v;
  }
  return out;
}

export function bytesToBits(bytes, msbFirst = true) {
  const bits = [];
  for (const b of bytes) for (let i = 0; i < 8; i++) bits.push((b >> (msbFirst ? 7 - i : i)) & 1);
  return bits;
}

export function bitStringToBytes(s) {
  const bits = String(s).replace(/[^01]/g, "").split("").map(Number);
  return bitsToBytes(bits, true);
}

/* ---------------- 可打印性 / 文本判定 ---------------- */

export function isPrintableByte(b) { return b === 9 || b === 10 || b === 13 || (b >= 32 && b !== 127); }

export function printableRatio(bytes) {
  if (!bytes.length) return 0;
  let n = 0;
  for (const b of bytes) if (isPrintableByte(b)) n++;
  return n / bytes.length;
}

const CJK = /[\u4e00-\u9fff\u3400-\u4dbf]/;

export function looksLikeText(s) {
  if (!s) return false;
  let ok = 0, bad = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (c === 9 || c === 10 || c === 13) continue;
    if (c < 32 || (c >= 0x7f && c < 0xa0)) { bad++; continue; }
    if (c >= 0x20) ok++;
  }
  return ok > 0 && bad / (ok + bad) < 0.02;
}

export function hasCJK(s) { return CJK.test(s); }

/* ---------------- CRC32 / Adler32 ---------------- */

export const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export function crc32Hex(bytes) { return crc32(bytes).toString(16).padStart(8, "0"); }

export function adler32(bytes) {
  let a = 1, b = 0;
  for (let i = 0; i < bytes.length; i++) {
    a = (a + bytes[i]) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

/* ---------------- MD5（纯实现，Node/浏览器一致） ---------------- */

const MD5_S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
const MD5_K = (() => {
  const k = new Uint32Array(64);
  for (let i = 0; i < 64; i++) k[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0;
  return k;
})();

export function md5(bytes) {
  const len = bytes.length;
  const bitLen = len * 8;
  const padded = new Uint8Array(((len + 8) >> 6) * 64 + 64);
  padded.set(bytes);
  padded[len] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 8, bitLen >>> 0, true);
  dv.setUint32(padded.length - 4, Math.floor(bitLen / 4294967296), true);

  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const M = new Uint32Array(16);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) M[i] = dv.getUint32(off + i * 4, true);
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      const s = MD5_S[(i >> 4) * 4 + (i % 4)];
      const tmp = D;
      D = C; C = B;
      const sum = (A + F + MD5_K[i] + M[g]) >>> 0;
      B = (B + ((sum << s) | (sum >>> (32 - s)))) >>> 0;
      A = tmp;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  const out = new Uint8Array(16);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, a0, true); odv.setUint32(4, b0, true);
  odv.setUint32(8, c0, true); odv.setUint32(12, d0, true);
  return out;
}

/* ---------------- WebCrypto 摘要（异步） ---------------- */

export async function digest(alg, bytes) {
  if (typeof crypto !== "undefined" && crypto.subtle) {
    const buf = await crypto.subtle.digest(alg, bytes);
    return new Uint8Array(buf);
  }
  throw new Error("当前环境不支持 " + alg);
}

/* ---------------- 压缩（浏览器 DecompressionStream；Node 走 zlib 兜底） ---------------- */

export async function inflateRaw(bytes) {
  if (typeof DecompressionStream !== "undefined") {
    const ds = new DecompressionStream("deflate-raw");
    const stream = new Blob([bytes]).stream().pipeThrough(ds);
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }
  const zlib = await import("node:zlib");
  return new Uint8Array(zlib.inflateRawSync(bytes));
}

export async function inflateZlib(bytes) {
  if (typeof DecompressionStream !== "undefined") {
    const ds = new DecompressionStream("deflate");
    const stream = new Blob([bytes]).stream().pipeThrough(ds);
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }
  const zlib = await import("node:zlib");
  return new Uint8Array(zlib.inflateSync(bytes));
}

export async function gzipInflate(bytes) {
  if (typeof DecompressionStream !== "undefined") {
    const ds = new DecompressionStream("gzip");
    const stream = new Blob([bytes]).stream().pipeThrough(ds);
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }
  const zlib = await import("node:zlib");
  return new Uint8Array(zlib.gunzipSync(bytes));
}

/* ---------------- 大整数任意进制 ---------------- */

export function bytesToBigInt(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
}

export function bigIntToBytes(n) {
  if (n === 0n) return new Uint8Array([0]);
  const out = [];
  while (n > 0n) { out.unshift(Number(n & 0xffn)); n >>= 8n; }
  return new Uint8Array(out);
}

export function encodeBaseBig(bytes, alphabet) {
  const base = BigInt(alphabet.length);
  let n = bytesToBigInt(bytes);
  if (n === 0n) return alphabet[0];
  let s = "";
  while (n > 0n) { s = alphabet[Number(n % base)] + s; n /= base; }
  return s;
}

export function decodeBaseBig(str, alphabet) {
  const base = BigInt(alphabet.length);
  let n = 0n;
  for (const ch of str) {
    const i = alphabet.indexOf(ch);
    if (i < 0) throw new Error("字符不在字母表中：" + ch);
    n = n * base + BigInt(i);
  }
  return bigIntToBytes(n);
}

/* ---------------- 杂项 ---------------- */

export function bytes(n, fill = 0) { return new Uint8Array(n).fill(fill); }

export function toBytes(v) {
  if (v instanceof Uint8Array) return v;
  if (Array.isArray(v)) return Uint8Array.from(v);
  if (typeof v === "string") return strBytes(v);
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  return new Uint8Array(0);
}

export function fmtSize(n) {
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KiB";
  if (n < 1073741824) return (n / 1048576).toFixed(2) + " MiB";
  return (n / 1073741824).toFixed(2) + " GiB";
}

export function fmtTime(ms) {
  const d = new Date(ms);
  const p = (x) => String(x).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}


/* 字节预览：可打印率高就出文本，否则给 hex + 可打印片段（隐写/解压类输出统一用它） */
export function bytePreview(bytes, max = 2400) {
  // 先找「有效前缀」：开头连续可打印、后面跟着一长串空字节（LSB/固定长度容器的典型形态）
  let zeroRun = -1, run = 0;
  for (let i = 0; i < Math.min(bytes.length, max * 2); i++) {
    if (bytes[i] === 0) { if (++run >= 12) { zeroRun = i - run + 1; break; } }
    else run = 0;
  }
  if (zeroRun > 8 && printableRatio(bytes.subarray(0, zeroRun)) > 0.92) {
    return bytesStr(bytes.subarray(0, zeroRun)).slice(0, max) +
      `\n\n…（其后 ${bytes.length - zeroRun} 字节为 0x00 / 非文本，完整内容见下载文件）`;
  }
  const pr = printableRatio(bytes);
  const runs = [];
  let cur = "";
  for (const b of bytes) {
    if (isPrintableByte(b)) cur += String.fromCharCode(b);
    else { if (cur.trim().length >= 4) runs.push(cur.trim()); cur = ""; }
  }
  if (cur.trim().length >= 4) runs.push(cur.trim());
  if (pr > 0.85) return bytesStr(bytes).replace(/[\u0000]+$/, "").slice(0, max);
  const hex = hexOf(bytes.subarray(0, 256));
  return `[hex 前 ${Math.min(256, bytes.length)} 字节]\n${hex}` +
    (runs.length ? `\n\n[可打印片段 ${runs.length} 段]\n${runs.slice(0, 24).map((x) => "  " + x.slice(0, 160)).join("\n")}` : "");
}

export function shannonEntropy(bytes) {
  if (!bytes.length) return 0;
  const freq = new Uint32Array(256);
  for (const b of bytes) freq[b]++;
  let h = 0;
  for (const f of freq) {
    if (!f) continue;
    const p = f / bytes.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export function hexdump(bytes, limit = 65536, width = 16) {
  const n = Math.min(bytes.length, limit);
  const lines = [];
  for (let off = 0; off < n; off += width) {
    const slice = bytes.subarray(off, Math.min(off + width, n));
    const hex = hexOf(slice, " ").padEnd(width * 3 - 1, " ");
    let asc = "";
    for (const b of slice) asc += b >= 32 && b < 127 ? String.fromCharCode(b) : ".";
    lines.push(`${off.toString(16).padStart(8, "0")}  ${hex}  |${asc}|`);
  }
  if (bytes.length > limit) lines.push(`… 共 ${bytes.length} 字节，已截断显示前 ${limit}`);
  return lines.join("\n");
}

export function zipObject(keys, vals) {
  const o = {};
  keys.forEach((k, i) => (o[k] = vals[i]));
  return o;
}

export function uniqBy(arr, fn) {
  const seen = new Set();
  return arr.filter((x) => { const k = fn(x); if (seen.has(k)) return false; seen.add(k); return true; });
}
