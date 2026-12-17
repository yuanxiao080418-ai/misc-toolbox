/*
 * mp3stego.js — 内置 MP3Stego 提取（纯 JS，零外部依赖）
 *
 * 原理（对照 MP3Stego 1.1.6 / StegoLib 源码实现）：
 *   1. 隐藏位写在每帧每个 granule、每个声道的 side info 字段 part2_3_length 的最低位。
 *   2. 选位序列由口令驱动：SHA-1(口令) 的 160 位作为初始位流（每 32 位一字、LSB 优先）；
 *      每 5 个字（20 字节内存布局）后，用「5 个字按 C UINT32 小端展开 + 口令」重新做 SHA-1；
 *      位流中 1=选中该槽位，0=跳过；每累计 3 个 0 再额外跳过一个 0（COUNT_MAX=3）。
 *   3. 选中槽位按解码顺序（帧 → granule → 声道）取出 bit0，LSB 优先拼成字节：
 *      前 4 字节 = lData（小端 UINT32），随后 lData 字节为密文。
 *   4. 密文用 3DES-EDE3-CBC 解密，IV=0；三个 8 字节密钥取自 SHA-1(口令) 摘要的 C 内存布局
 *      （每个 32 位字小端存储后，偏移 0、6、12 各取 8 字节）。末块最后一字节为有效字节数。
 *   5. 解出的明文是 gzip 流，解压即得隐藏文件内容。
 */
import { fmtSize, bytePreview, gzipInflate } from "./util.js";
import { register } from "./registry.js";

/* ================= SHA-1（同步，返回 5 个 32 位大字） ================= */

function sha1Words(bytes) {
  const ml = bytes.length * 8;
  const total = ((bytes.length + 1 + 8 + 63) >> 6) << 6;
  const msg = new Uint8Array(total);
  msg.set(bytes);
  msg[bytes.length] = 0x80;
  const dv = new DataView(msg.buffer);
  dv.setUint32(total - 8, Math.floor(ml / 0x100000000), false);
  dv.setUint32(total - 4, ml >>> 0, false);
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Uint32Array(80);
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 80; i++) {
      const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = (x << 1) | (x >>> 31);
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) { f = ((b & c) | (~b & d)) >>> 0; k = 0x5a827999; }
      else if (i < 40) { f = (b ^ c ^ d) >>> 0; k = 0x6ed9eba1; }
      else if (i < 60) { f = ((b & c) | (b & d) | (c & d)) >>> 0; k = 0x8f1bbcdc; }
      else { f = (b ^ c ^ d) >>> 0; k = 0xca62c1d6; }
      const tmp = ((((a << 5) | (a >>> 27)) >>> 0) + f + e + k + w[i]) >>> 0;
      e = d; d = c; c = ((b << 30) | (b >>> 2)) >>> 0; b = a; a = tmp;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
  }
  return [h0, h1, h2, h3, h4];
}

/* ================= 选位 PRNG（复刻 GetPseudoRandomBit） ================= */

function makePrng(pw) {
  let h = sha1Words(pw);
  let blk = 0, bit = 0, cnt = 0;
  return function next() {
    for (;;) {
      const res = (h[blk] >>> bit) & 1;
      if (!res) cnt++;
      bit++;
      if (bit === 32) {
        bit = 0; blk++;
        if (blk === 5) {
          blk = 0;
          const msg = new Uint8Array(20 + pw.length);
          for (let i = 0; i < 5; i++) {
            msg[4 * i] = h[i] & 255;
            msg[4 * i + 1] = (h[i] >>> 8) & 255;
            msg[4 * i + 2] = (h[i] >>> 16) & 255;
            msg[4 * i + 3] = (h[i] >>> 24) & 255;
          }
          msg.set(pw, 20);
          h = sha1Words(msg);
        }
      }
      if (cnt === 3) { cnt = 0; continue; } // 每 COUNT_MAX 个 0 额外跳过一个 0
      return res;
    }
  };
}

/* ================= DES / 3DES-EDE3-CBC ================= */

const IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7];
const FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25];
const E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1];
const P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25];
const PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4];
const PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32];
const SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
const SBOX = [
  [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7, 0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8, 4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0, 15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
  [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10, 3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5, 0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15, 13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
  [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8, 13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1, 13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7, 1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
  [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15, 13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9, 10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4, 3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
  [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9, 14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6, 4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14, 11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
  [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11, 10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8, 9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6, 4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
  [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1, 13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6, 1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2, 6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
  [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7, 1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2, 7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8, 2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
];

function bytesToBits(bytes) {
  const bits = new Array(bytes.length * 8);
  for (let i = 0; i < bytes.length; i++) {
    for (let j = 0; j < 8; j++) bits[i * 8 + j] = (bytes[i] >> (7 - j)) & 1;
  }
  return bits;
}
function permute(bits, table) {
  const out = new Array(table.length);
  for (let i = 0; i < table.length; i++) out[i] = bits[table[i] - 1];
  return out;
}
function desSubkeys(keyBytes) {
  const kb = permute(bytesToBits(keyBytes), PC1);
  let C = kb.slice(0, 28), D = kb.slice(28, 56);
  const sub = [];
  for (let r = 0; r < 16; r++) {
    const s = SHIFTS[r];
    C = C.slice(s).concat(C.slice(0, s));
    D = D.slice(s).concat(D.slice(0, s));
    sub.push(permute(C.concat(D), PC2));
  }
  return sub;
}
function desBlock(blockBits, subkeys, decrypt) {
  const b = permute(blockBits, IP);
  let L = b.slice(0, 32), R = b.slice(32, 64);
  for (let r = 0; r < 16; r++) {
    const k = subkeys[decrypt ? 15 - r : r];
    const ER = permute(R, E);
    for (let i = 0; i < 48; i++) ER[i] ^= k[i];
    const f = new Array(32);
    for (let i = 0; i < 8; i++) {
      const o = i * 6;
      const row = (ER[o] << 1) | ER[o + 5];
      const col = (ER[o + 1] << 3) | (ER[o + 2] << 2) | (ER[o + 3] << 1) | ER[o + 4];
      const v = SBOX[i][row * 16 + col];
      f[i * 4] = (v >> 3) & 1; f[i * 4 + 1] = (v >> 2) & 1;
      f[i * 4 + 2] = (v >> 1) & 1; f[i * 4 + 3] = v & 1;
    }
    const PF = permute(f, P);
    const newR = L.map((x, i) => x ^ PF[i]);
    L = R; R = newR;
  }
  return permute(R.concat(L), FP);
}
function bitsToBytes(bits) {
  const out = new Uint8Array(bits.length / 8);
  for (let i = 0; i < out.length; i++) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | bits[i * 8 + j];
    out[i] = v;
  }
  return out;
}
function des3DecryptCbc(key24, ct, iv) {
  const k1 = desSubkeys(key24.subarray(0, 8));
  const k2 = desSubkeys(key24.subarray(8, 16));
  const k3 = desSubkeys(key24.subarray(16, 24));
  let prev = iv;
  const out = new Uint8Array(ct.length);
  for (let off = 0; off + 8 <= ct.length; off += 8) {
    const cbytes = ct.subarray(off, off + 8);
    const c = bytesToBits(cbytes);
    // EDE 解密：D_K1( E_K2( D_K3(C) ) )
    const x1 = desBlock(c, k3, true);
    const x2 = desBlock(x1, k2, false);
    const p = bitsToBytes(desBlock(x2, k1, true));
    for (let i = 0; i < 8; i++) { out[off + i] = p[i] ^ prev[i]; }
    prev = cbytes;
  }
  return out;
}

/* ================= MPEG 音频帧 / Layer III side info 解析 ================= */

const BR1 = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320];
const BR2 = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
const SRATES = { 3: [44100, 48000, 32000], 2: [22050, 24000, 16000], 0: [11025, 12000, 8000] };

class BitR {
  constructor(d, byteOff) { this.d = d; this.p = byteOff * 8; }
  bits(n) {
    let v = 0;
    for (let i = 0; i < n; i++) {
      v = (v << 1) | ((this.d[this.p >> 3] >> (7 - (this.p & 7))) & 1);
      this.p++;
    }
    return v;
  }
}

function granuleBits(b, baseByte, verBits, nch) {
  const r = new BitR(b, baseByte);
  const vals = [];
  if (verBits === 3) { // MPEG-1
    r.bits(9);
    r.bits(nch === 1 ? 5 : 3);
    r.bits(4 * nch);
    for (let g = 0; g < 2; g++) {
      for (let c = 0; c < nch; c++) {
        vals.push(r.bits(12) & 1);
        r.bits(9); r.bits(8); r.bits(4);
        const ws = r.bits(1);
        if (ws) { r.bits(3); r.bits(10); r.bits(9); }
        else { r.bits(15); r.bits(7); }
        r.bits(3);
      }
    }
  } else { // MPEG-2 / 2.5 LSF
    r.bits(8);
    r.bits(nch === 1 ? 1 : 2);
    for (let c = 0; c < nch; c++) {
      vals.push(r.bits(12) & 1);
      r.bits(9); r.bits(8); r.bits(9);
      const ws = r.bits(1);
      if (ws) { r.bits(3); r.bits(10); r.bits(9); }
      else { r.bits(15); r.bits(7); }
      r.bits(3);
    }
  }
  return vals;
}

/** 扫描 MPEG Layer III 帧，返回 { frames, slots: [part2_3_length LSB...], desc } */
export function mp3StegoSlots(bytes) {
  let i = 0;
  if (bytes.length > 10 && bytes[0] === 0x49 && bytes[1] === 0x44 && bytes[2] === 0x33) {
    const sz = ((bytes[6] & 0x7f) << 21) | ((bytes[7] & 0x7f) << 14) | ((bytes[8] & 0x7f) << 7) | (bytes[9] & 0x7f);
    i = 10 + sz;
  }
  const slots = [];
  let frames = 0, nch = 0, verBits = 0, br = 0, sr = 0;
  while (i + 4 <= bytes.length) {
    if (bytes[i] === 0xff && (bytes[i + 1] & 0xe0) === 0xe0) {
      const vb = (bytes[i + 1] >> 3) & 3;
      const lb = (bytes[i + 1] >> 1) & 3;
      const bri = (bytes[i + 2] >> 4) & 0xf;
      const sri = (bytes[i + 2] >> 2) & 3;
      const pad = (bytes[i + 2] >> 1) & 1;
      const mode = (bytes[i + 3] >> 6) & 3;
      if (lb === 1 && SRATES[vb] && bri > 0 && bri < 15 && sri < 3) {
        const bitrate = (vb === 3 ? BR1 : BR2)[bri];
        const rate = SRATES[vb][sri];
        const flen = Math.floor((vb === 3 ? 144 : 72) * bitrate * 1000 / rate) + pad;
        if (flen > 4 && i + flen <= bytes.length) {
          const c = mode === 3 ? 1 : 2;
          const vals = granuleBits(bytes, i + 4, vb, c);
          for (const v of vals) slots.push(v);
          frames++; nch = c; verBits = vb; br = bitrate; sr = rate;
          i += flen;
          continue;
        }
      }
    }
    i++;
  }
  return { frames, slots, nch, verBits, br, sr };
}

/* ================= 单口令提取 ================= */

const KEY_IV = new Uint8Array(8);

function extractWithPw(slots, pwBytes) {
  const next = makePrng(pwBytes);
  const sel = [];
  for (let i = 0; i < slots.length; i++) if (next()) sel.push(slots[i]);
  if (sel.length < 40) return null;
  const out = new Uint8Array(sel.length >> 3);
  for (let k = 0; k < out.length; k++) {
    let v = 0;
    const o = k * 8;
    for (let j = 0; j < 8; j++) v |= sel[o + j] << j;
    out[k] = v;
  }
  const lData = out[0] | (out[1] << 8) | (out[2] << 16) | (out[3] << 24);
  if (lData < 8 || lData + 4 > out.length || lData > 8 * 1024 * 1024) return null;
  const ct = out.subarray(4, 4 + lData);
  const hw = sha1Words(pwBytes);
  const mem = new Uint8Array(20);
  for (let k = 0; k < 5; k++) {
    mem[4 * k] = hw[k] & 255; mem[4 * k + 1] = (hw[k] >>> 8) & 255;
    mem[4 * k + 2] = (hw[k] >>> 16) & 255; mem[4 * k + 3] = (hw[k] >>> 24) & 255;
  }
  const key = new Uint8Array(24);
  key.set(mem.subarray(0, 8), 0);
  key.set(mem.subarray(6, 14), 8);
  key.set(mem.subarray(12, 20), 16);
  const pt = des3DecryptCbc(key, ct, KEY_IV);
  const rem = pt[pt.length - 1];
  if (rem > 7) return null;
  const gz = pt.subarray(0, pt.length - 8 + rem);
  if (gz.length < 3 || gz[0] !== 0x1f || gz[1] !== 0x8b) return null;
  return { lData, gz };
}

/* ================= 内置口令字典（与 ZIP 爆破共用同一套常见口令） ================= */

const MP3STEGO_DICT = [
  "123456", "password", "12345678", "admin", "flag", "ctf", "1234", "000000", "111111", "123123",
  "qwerty", "abc123", "1qaz2wsx", "root", "test", "zip", "letmein", "iloveyou", "666666", "888888",
  "12345", "1234567", "123456789", "1234567890", "123123123", "11111111", "0000", "00000",
  "123", "321", "520", "5201314", "112233", "121212", "654321", "987654321", "147258369",
  "password1", "passw0rd", "P@ssw0rd", "P@ssword", "qwerty123", "qwertyuiop", "1q2w3e4r", "1q2w3e",
  "asd123", "zxcvbnm", "admin123", "root123", "test123", "guest", "welcome", "changeme", "secret",
  "woaini", "7758521", "a123456", "aa123456", "123qwe", "qwe123", "123abc", "1qaz2wsx3edc",
];

const FLAG_RE = /[A-Za-z0-9_]{1,24}\{[^}\r\n]{1,200}\}/;

register({
  id: "mp3stego-extract",
  cat: "audio",
  name: "MP3Stego 提取（自动口令）",
  desc: "纯 JS 内置 MP3Stego 解码：解析每帧 side info 的 part2_3_length 最低位，按口令 SHA-1 伪随机选位 → 3DES-EDE3-CBC 解密 → gzip 解压；口令留空自动跑内置 62 条字典并抽 flag。",
  tags: ["stego", "ctf", "hot"],
  kind: "file",
  params: [
    { key: "pw", label: "口令（留空=自动尝试内置字典）", type: "text", default: "" },
    { key: "dict", label: "自定义字典（每行一个，留空用内置 62 条）", type: "textarea", default: "" },
  ],
  runFile: async (bytes, p, ctx) => {
    const info = mp3StegoSlots(bytes);
    if (!info.frames) throw new Error("不是 MPEG Layer III（MP3）音频：找不到有效 Layer III 帧");
    const enc = new TextEncoder();
    let words = p.dict ? p.dict.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) : MP3STEGO_DICT;
    let manual = false;
    if (String(p.pw || "").length) { words = [String(p.pw)]; manual = true; }
    const t0 = performance.now();
    let hit = null, hitPw = "", hitIdx = -1;
    for (let k = 0; k < words.length; k++) {
      const r = extractWithPw(info.slots, enc.encode(words[k]));
      if (r) {
        let text = null;
        try {
          const out = await gzipInflate(r.gz);
          text = new TextDecoder("utf-8", { fatal: false }).decode(out);
          hit = { ...r, out, text };
        } catch {
          continue; // 极小概率的伪命中：gzip 校验失败继续试
        }
        hitPw = words[k]; hitIdx = k;
        break;
      }
    }
    const ms = Math.round(performance.now() - t0);
    const head = [
      `MP3Stego 提取：${ctx?.name || "输入文件"}　${fmtSize(bytes.length)}`,
      `MPEG Layer III 帧 ${info.frames} 个 · 隐藏位槽位 ${info.slots.length} 个（每帧 ${info.nch === 1 ? 2 : 4} 个：granule × 声道）· ${info.sr} Hz · ${info.br} kbps · ${info.nch === 1 ? "单声道" : "双声道"}`,
    ];
    if (!hit) {
      return {
        text: [
          ...head,
          `尝试口令 ${words.length} 个（${ms} ms）未命中。`,
          "",
          "可能原因：",
          "· 口令不在字典内 → 在「口令」栏填候选口令，或在「自定义字典」栏粘贴更全的字典（每行一个）",
          "· 文件不是 MP3Stego 隐写（可先用「MP3 帧 / ID3」看 side info 是否有异常）",
        ].join("\n"),
      };
    }
    const flag = (hit.text.match(FLAG_RE) || [])[0] || "";
    const lines = [
      ...head,
      "",
      `★ 命中口令：${hitPw}${manual ? "（手动指定）" : `（内置字典第 ${hitIdx + 1}/${words.length} 个，${ms} ms）`}`,
      `lData ${hit.lData} 字节（3DES-EDE3-CBC 解密）→ gzip 解压得 ${fmtSize(hit.out.length)} 明文`,
      flag ? `★ flag：${flag}` : "未匹配到 xxx{...} 形态的 flag，见下方明文",
      "",
      "隐藏内容：",
      bytePreview(hit.out, 4000),
    ];
    const base = (ctx?.name || "mp3stego").replace(/\.[A-Za-z0-9]{1,8}$/, "");
    return {
      text: lines.join("\n"),
      files: [{ name: `${base}.hidden.txt`, mime: "text/plain", bytes: hit.out }],
    };
  },
});

