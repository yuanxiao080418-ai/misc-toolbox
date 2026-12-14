/*
 * buddha.js — 与佛论禅（keyfc tudoucode，俗称「佛曰」/「土豆码」）
 *
 * 网上流传「与佛论禅 = Base64 换汉字」是错的，那是仿制品的做法。
 * 原站（keyfc.net/bbs/tools/tudoucode.aspx）是 ASP.NET 实现，真实结构为：
 *
 *   V1「佛曰：」   UTF-16LE(明文) → AES-256-CBC(PKCS7) → 128 字表映射
 *                  （字节 ≥0x80 时先插一个随机「关键字」，再映射 b^0x80）
 *   V2「如是我闻：」UTF-8 → 7z(LZMA1) → AES-256-CBC → 256 字表映射
 *
 * 密钥与 IV 硬编码在服务端，所以它只防关键词检索、不防人。
 * 算法与字表来源：dragonxash/yufolunchan-offline（MIT），此处改写为 ES 模块。
 *
 * 为什么很多在线工具解不开：字表大量使用繁体（諳/罰/缽/皤/寫…），
 * 复制过程中被「繁体转简体」改写后就对不上表了 —— 本模块会把失败字符逐个报出来。
 */
import { register } from "./registry.js";
import { cbcDecrypt, cbcEncrypt, pkcs7Unpad } from "./aes.js";

/* ---------------- 字表 ---------------- */
const TABLE1 = ("滅 苦 婆 娑 耶 陀 跋 多 漫 都 殿 悉 夜 爍 帝 吉 " +
  "利 阿 無 南 那 怛 喝 羯 勝 摩 伽 謹 波 者 穆 僧 " +
  "室 藝 尼 瑟 地 彌 菩 提 蘇 醯 盧 呼 舍 佛 參 沙 " +
  "伊 隸 麼 遮 闍 度 蒙 孕 薩 夷 迦 他 姪 豆 特 逝 " +
  "朋 輸 楞 栗 寫 數 曳 諦 羅 曰 咒 即 密 若 般 故 " +
  "不 實 真 訶 切 一 除 能 等 是 上 明 大 神 知 三 " +
  "藐 耨 得 依 諸 世 槃 涅 竟 究 想 夢 倒 顛 離 遠 " +
  "怖 恐 有 礙 心 所 以 亦 智 道 。 集 盡 死 老 至").split(" ");

const TABLE2 = ("謹 穆 僧 室 藝 瑟 彌 提 蘇 醯 盧 呼 舍 參 沙 伊 " +
  "隸 麼 遮 闍 度 蒙 孕 薩 夷 他 姪 豆 特 逝 輸 楞 " +
  "栗 寫 數 曳 諦 羅 故 實 訶 知 三 藐 耨 依 槃 涅 " +
  "竟 究 想 夢 倒 顛 遠 怖 恐 礙 以 亦 智 盡 老 至 " +
  "吼 足 幽 王 告 须 弥 灯 护 金 刚 游 戏 宝 胜 通 " +
  "药 师 琉 璃 普 功 德 山 善 住 过 去 七 未 来 贤 " +
  "劫 千 五 百 万 花 亿 定 六 方 名 号 东 月 殿 妙 " +
  "尊 树 根 西 皂 焰 北 清 数 精 进 首 下 寂 量 诸 " +
  "多 释 迦 牟 尼 勒 阿 閦 陀 中 央 众 生 在 界 者 " +
  "行 于 及 虚 空 慈 忧 各 令 安 稳 休 息 昼 夜 修 " +
  "持 心 求 诵 此 经 能 灭 死 消 除 毒 害 高 开 文 " +
  "殊 利 凉 如 念 即 说 曰 帝 毘 真 陵 乾 梭 哈 敬 " +
  "禮 奉 祖 先 孝 雙 親 守 重 師 愛 兄 弟 信 朋 友 " +
  "睦 宗 族 和 鄉 夫 婦 教 孫 時 便 廣 積 陰 難 濟 " +
  "急 恤 孤 憐 貧 創 廟 宇 印 造 經 捨 藥 施 茶 戒 " +
  "殺 放 橋 路 矜 寡 拔 困 粟 惜 福 排 解 紛 捐 資").split(" ");

const MARK = "冥 奢 梵 呐 俱 哆 怯 諳 罰 侄 缽 皤".split(" ");

const KEY = asciiKey("XDXDtudou@KeyFansClub^_^Encode!!", 32);
const IV = asciiKey("Potato@Key@_@=_=", 16);
const HEAD1 = "佛曰：", HEAD2 = "如是我闻：";

function asciiKey(s, n) {
  const a = new Uint8Array(n);
  for (let i = 0; i < n; i++) a[i] = i < s.length ? s.charCodeAt(i) : 0;
  return a;
}

/* ---------------- 编解码 ---------------- */
function utf16le(str) {
  const b = new Uint8Array(str.length * 2);
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    b[2 * i] = c & 0xff;
    b[2 * i + 1] = (c >>> 8) & 0xff;
  }
  return b;
}

function fromUtf16le(b) {
  let s = "";
  for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode(b[i] | (b[i + 1] << 8));
  return s;
}

export function detectBuddha(text) {
  const t = String(text || "").trim();
  if (/^佛曰[:：]/.test(t)) return 1;
  if (/^如是我闻[:：]/.test(t)) return 2;
  return 0;
}

function stripHead(body) {
  return body.replace(/^\s*(佛曰|如是我闻)\s*[:：]\s*/, "").replace(/[\s\u3000]+/g, "");
}

export function decodeBuddha(text, opts = {}) {
  const raw = String(text || "");
  let ver = detectBuddha(raw);
  if (!ver) ver = opts.version === "2" ? 2 : opts.version === "1" ? 1 : 1;
  if (opts.version === "1" || opts.version === "2") ver = Number(opts.version);
  const body = stripHead(raw);
  if (!body) throw new Error("密文为空：需要「佛曰：」或「如是我闻：」开头的完整串");

  const chars = [...body];
  const fail = (bad) => {
    const uniq = [...new Set(bad)].slice(0, 12);
    throw new Error(
      `有 ${uniq.length} 个字符不在 V${ver} 字表里：${uniq.join(" ")}\n` +
      `最常见原因是被「繁体 → 简体」自动转换过（諳→谙、罰→罚、缽→钵、寫→写 等）。\n` +
      `请换用未经转换的原始密文；若确认是 V2，可在参数里把版本切到「如是我闻 V2」。`,
    );
  };

  let bytes;
  if (ver === 1) {
    const out = [];
    const bad = [];
    for (let i = 0; i < chars.length; i++) {
      if (MARK.indexOf(chars[i]) >= 0) {
        // 关键字：后面紧跟的那一个字才是数据（+128）
        const next = chars[++i];
        const idx = next === undefined ? -1 : TABLE1.indexOf(next);
        if (idx < 0) { bad.push(next === undefined ? chars[i - 1] : next); continue; }
        out.push(idx + 128);
      } else {
        const idx = TABLE1.indexOf(chars[i]);
        if (idx < 0) { bad.push(chars[i]); continue; }
        out.push(idx);
      }
    }
    if (bad.length) fail(bad);
    bytes = new Uint8Array(out);
  } else {
    const bad = [];
    bytes = new Uint8Array(chars.length);
    for (let i = 0; i < chars.length; i++) {
      const idx = TABLE2.indexOf(chars[i]);
      if (idx < 0) { bad.push(chars[i]); continue; }
      bytes[i] = idx;
    }
    if (bad.length) fail(bad);
  }

  const dec = pkcs7Unpad(cbcDecrypt(KEY, IV, bytes));
  if (ver === 1) {
    return { version: 1, text: fromUtf16le(dec), bytes: bytes.length, plainBytes: dec.length };
  }
  const z = parse7z(dec);
  return { version: 2, text: new TextDecoder("utf-8").decode(z), bytes: bytes.length, plainBytes: z.length };
}

export function encodeBuddha(text, opts = {}) {
  const ver = Number(opts.version) === 2 ? 2 : 1;
  if (ver === 1) {
    const enc = cbcEncrypt(KEY, IV, utf16le(String(text)));
    let s = "";
    for (let i = 0; i < enc.length; i++) {
      if (enc[i] >= 0x80) s += MARK[Math.floor(Math.random() * MARK.length)] + TABLE1[enc[i] ^ 0x80];
      else s += TABLE1[enc[i]];
    }
    return HEAD1 + s;
  }
  const z = build7z(new TextEncoder().encode(String(text)), "default");
  const enc = cbcEncrypt(KEY, IV, z);
  let s = "";
  for (let i = 0; i < enc.length; i++) s += TABLE2[enc[i]];
  return HEAD2 + s;
}

/* ================= 7z（单文件，Copy 存储） ================= */
function u32le(v) { return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff]; }
function u64le(v) {
  const lo = v % 4294967296, hi = Math.floor(v / 4294967296);
  return u32le(lo).concat(u32le(hi));
}
function rdU32(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }
function rdU64(b, o) { return rdU32(b, o) + rdU32(b, o + 4) * 4294967296; }

function wnum(out, value) {
  let v = value;
  if (v < 0x80) { out.push(v); return; }
  const bytes = [];
  let t = v;
  while (t > 0) { bytes.push(t & 0xff); t = Math.floor(t / 256); }
  const n = bytes.length;
  let first = 0;
  for (let i = 0; i < n - 1; i++) first |= (0x80 >> i);
  first |= bytes[n - 1];
  out.push(first);
  for (let i = n - 2; i >= 0; i--) out.push(bytes[i]);
}

function rnum(b, p) {
  let first = b[p++], mask = 0x80, value = 0;
  for (let i = 0; i < 8; i++) {
    if (!(first & mask)) { value += (first & (mask - 1)) * Math.pow(2, 8 * i); return [value, p]; }
    value += b[p] * Math.pow(2, 8 * i);
    p++;
    mask >>= 1;
  }
  return [value, p];
}

function crc32js(buf) {
  let c = 0xFFFFFFFF;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
  }
  return (c ^ 0xFFFFFFFF) >>> 0;
}

function build7z(content, name) {
  const payload = content;
  const nameUtf16 = [];
  const nm = name + "\u0000";
  for (let i = 0; i < nm.length; i++) {
    const c = nm.charCodeAt(i);
    nameUtf16.push(c & 0xff, (c >>> 8) & 0xff);
  }
  const h = [];
  h.push(0x01, 0x04);
  h.push(0x06, 0x00, 0x01, 0x09);
  wnum(h, payload.length);
  h.push(0x00);
  h.push(0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00); // kFolder: 1 folder / 1 coder / flags=idSize1 / id=0x00 Copy
  h.push(0x0C); wnum(h, content.length);
  h.push(0x00);
  h.push(0x08, 0x0A, 0x01);
  u32le(crc32js(content)).forEach((b) => h.push(b));
  h.push(0x00, 0x00);
  h.push(0x05, 0x01);
  h.push(0x11); wnum(h, nameUtf16.length + 1); h.push(0x00);
  nameUtf16.forEach((b) => h.push(b));
  h.push(0x00, 0x00);

  const hdr = new Uint8Array(h);
  const total = new Uint8Array(32 + payload.length + hdr.length);
  total.set([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x03], 0);
  const tail = u64le(payload.length).concat(u64le(hdr.length), u32le(crc32js(hdr)));
  total.set(tail, 12);
  total.set(u32le(crc32js(new Uint8Array(tail))), 8);
  total.set(payload, 32);
  total.set(hdr, 32 + payload.length);
  return total;
}

function parse7z(data) {
  if (data[0] !== 0x37 || data[1] !== 0x7A) throw new Error("解出的不是 7z 数据（密文或版本可能不对）");
  const nextOff = rdU64(data, 12), nextSize = rdU64(data, 20);
  let p = 32 + nextOff;
  const end = p + nextSize;
  const info = { folders: [] };
  if (data[p++] !== 0x01) throw new Error("7z 头解析失败");
  while (p < end) {
    const t = data[p++];
    if (t === 0x00) break;
    if (t === 0x04) {
      while (p < end) {
        const st = data[p++];
        if (st === 0x00) break;
        if (st === 0x06) {
          let v;
          [info.packPos, p] = rnum(data, p);
          let num;
          [num, p] = rnum(data, p);
          while (p < end) {
            const s2 = data[p++];
            if (s2 === 0x00) break;
            if (s2 === 0x09) {
              info.packSizes = [];
              for (let i = 0; i < num; i++) { [v, p] = rnum(data, p); info.packSizes.push(v); }
            } else { [v, p] = rnum(data, p); p += v; }
          }
        } else if (st === 0x07) {
          while (p < end) {
            const s2 = data[p++];
            if (s2 === 0x00) break;
            if (s2 === 0x0B) {
              let numF;
              [numF, p] = rnum(data, p);
              p++;
              for (let i = 0; i < numF; i++) {
                let numC;
                [numC, p] = rnum(data, p);
                const f = { coders: [], numOut: 0 };
                for (let c = 0; c < numC; c++) {
                  const flags = data[p++];
                  const idSize = flags & 0x0F, complex = flags & 0x10, hasAttr = flags & 0x20;
                  const id = [];
                  for (let k = 0; k < idSize; k++) id.push(data[p++]);
                  let nin = 1, nout = 1;
                  if (complex) { [nin, p] = rnum(data, p); [nout, p] = rnum(data, p); }
                  let props = null;
                  if (hasAttr) { let ps; [ps, p] = rnum(data, p); props = data.subarray(p, p + ps); p += ps; }
                  f.coders.push({ id, nin, nout, props });
                  f.numOut += nout;
                }
                info.folders.push(f);
              }
            } else if (s2 === 0x0C) {
              info.unpackSizes = [];
              for (const f of info.folders) {
                for (let i = 0; i < f.numOut; i++) { let v; [v, p] = rnum(data, p); info.unpackSizes.push(v); }
              }
            } else { let v; [v, p] = rnum(data, p); p += v; }
          }
        } else if (st === 0x08) {
          p = end;
        } else { let v; [v, p] = rnum(data, p); p += v; }
      }
    } else { let v; [v, p] = rnum(data, p); p += v; }
  }
  const f = info.folders[0], c = f.coders[0];
  const start = 32 + (info.packPos || 0);
  const packed = data.subarray(start, start + info.packSizes[0]);
  const unpackSize = info.unpackSizes[0];
  const idHex = c.id.map((b) => b.toString(16).padStart(2, "0")).join("");
  if (idHex === "00") return packed.slice(0, unpackSize);
  if (idHex === "030101") {
    const d = c.props[0], lc = d % 9, lp = ((d / 9) | 0) % 5, pb = (((d / 9) | 0) / 5 | 0) % 5;
    return lzmaDecode(packed, unpackSize, lc, lp, pb);
  }
  if (idHex === "21") throw new Error("V2 用了 LZMA2，本模块只支持原版 LZMA1");
  throw new Error("不支持的 7z 压缩算法：" + idHex);
}

/* ================= LZMA1 解码 ================= */
export function lzmaDecode(input, unpackSize, lc, lp, pb) {
  const rd = {
    data: input, pos: 0, range: 0xFFFFFFFF, code: 0,
    norm() {
      if (this.range < (1 << 24)) {
        this.range = (this.range << 8) >>> 0;
        this.code = ((this.code << 8) | (this.data[this.pos++] || 0)) >>> 0;
      }
    },
    bit(probs, i) {
      const prob = probs[i];
      const bound = ((this.range >>> 11) * prob) >>> 0;
      let s;
      if ((this.code >>> 0) < bound) {
        this.range = bound;
        probs[i] = prob + ((2048 - prob) >>> 5);
        s = 0;
      } else {
        this.range = (this.range - bound) >>> 0;
        this.code = (this.code - bound) >>> 0;
        probs[i] = prob - (prob >>> 5);
        s = 1;
      }
      this.norm();
      return s;
    },
    direct(count) {
      let res = 0;
      for (let i = 0; i < count; i++) {
        this.range >>>= 1;
        const t = ((this.code - this.range) >>> 31) ? 1 : 0;
        if (t === 0) this.code = (this.code - this.range) >>> 0;
        res = (res << 1) | (1 - t);
        this.norm();
      }
      return res >>> 0;
    },
  };
  rd.pos = 1;
  for (let i = 0; i < 4; i++) rd.code = ((rd.code << 8) | input[rd.pos++]) >>> 0;

  const posStateMask = (1 << pb) - 1, litPosMask = (1 << lp) - 1;
  const numLit = 1 << (lc + lp);
  let o = 0;
  const LIT = o; o += numLit * 0x300;
  const IS_MATCH = o; o += 12 * 16;
  const IS_REP = o; o += 12;
  const IS_REP_G0 = o; o += 12;
  const IS_REP_G1 = o; o += 12;
  const IS_REP_G2 = o; o += 12;
  const IS_REP0_LONG = o; o += 12 * 16;
  const POS_SLOT = o; o += 4 * 64;
  const SPEC_POS = o; o += 128 - 14;
  const ALIGN = o; o += 16;
  const LEN_C = o; o += 1;
  const LEN_LOW = o; o += 16 * 8;
  const LEN_MID = o; o += 16 * 8;
  const LEN_HIGH = o; o += 256;
  const RLEN_C = o; o += 1;
  const RLEN_LOW = o; o += 16 * 8;
  const RLEN_MID = o; o += 16 * 8;
  const RLEN_HIGH = o; o += 256;
  const probs = new Uint16Array(o).fill(1024);

  function treeDecode(off, bits) {
    let m = 1, sym = 0;
    for (let i = 0; i < bits; i++) {
      const b = rd.bit(probs, off + m);
      m = (m << 1) + b;
      sym = (sym << 1) | b;
    }
    return sym;
  }
  function revDecode(off, bits) {
    let m = 1, sym = 0;
    for (let i = 0; i < bits; i++) {
      const b = rd.bit(probs, off + m);
      m = (m << 1) + b;
      sym |= (b << i);
    }
    return sym;
  }
  function lenDecode(cOff, lowOff, midOff, highOff, posState) {
    if (rd.bit(probs, cOff) === 0) return treeDecode(lowOff + (posState << 3), 3);
    if (rd.bit(probs, cOff + 1) === 0) return 8 + treeDecode(midOff + (posState << 3), 3);
    return 16 + treeDecode(highOff, 8);
  }

  const out = new Uint8Array(unpackSize);
  let state = 0, rep0 = 0, rep1 = 0, rep2 = 0, rep3 = 0, nowPos = 0, prevByte = 0;
  while (nowPos < unpackSize) {
    const posState = nowPos & posStateMask;
    if (rd.bit(probs, IS_MATCH + (state << 4) + posState) === 0) {
      const litState = ((nowPos & litPosMask) << lc) + (prevByte >>> (8 - lc));
      const p = LIT + litState * 0x300;
      let sym = 1;
      if (state >= 7) {
        let mb = out[nowPos - rep0 - 1] || 0;
        do {
          const mbbit = (mb >> 7) & 1;
          mb = (mb << 1) & 0xff;
          const bit = rd.bit(probs, p + ((1 + mbbit) << 8) + sym);
          sym = ((sym << 1) + bit) & 0x1ff;
          if (mbbit !== bit) {
            while (sym < 0x100) {
              const b2 = rd.bit(probs, p + sym);
              sym = ((sym << 1) + b2) & 0x1ff;
            }
            break;
          }
        } while (sym < 0x100);
      } else {
        do {
          const b2 = rd.bit(probs, p + sym);
          sym = ((sym << 1) + b2) & 0x1ff;
        } while (sym < 0x100);
      }
      prevByte = sym & 0xff;
      out[nowPos++] = prevByte;
      state = state < 4 ? 0 : (state < 10 ? state - 3 : state - 6);
      continue;
    }
    let len;
    if (rd.bit(probs, IS_REP + state) === 1) {
      if (rd.bit(probs, IS_REP_G0 + state) === 0) {
        if (rd.bit(probs, IS_REP0_LONG + (state << 4) + posState) === 0) {
          state = state < 7 ? 9 : 11;
          out[nowPos] = out[nowPos - rep0 - 1];
          nowPos++;
          prevByte = out[nowPos - 1];
          continue;
        }
      } else {
        let dist;
        if (rd.bit(probs, IS_REP_G1 + state) === 0) dist = rep1;
        else {
          if (rd.bit(probs, IS_REP_G2 + state) === 0) dist = rep2;
          else { dist = rep3; rep3 = rep2; }
          rep2 = rep1;
        }
        rep1 = rep0;
        rep0 = dist;
      }
      len = 2 + lenDecode(RLEN_C, RLEN_LOW, RLEN_MID, RLEN_HIGH, posState);
      state = state < 7 ? 8 : 11;
    } else {
      rep3 = rep2; rep2 = rep1; rep1 = rep0;
      len = 2 + lenDecode(LEN_C, LEN_LOW, LEN_MID, LEN_HIGH, posState);
      const lenToPos = Math.min(len - 2, 3);
      const posSlot = treeDecode(POS_SLOT + (lenToPos << 6), 6);
      if (posSlot >= 4) {
        const numDirect = (posSlot >> 1) - 1;
        rep0 = ((2 | (posSlot & 1)) << numDirect);
        if (posSlot < 14) rep0 += revDecode(SPEC_POS + rep0 - posSlot - 1, numDirect);
        else {
          rep0 += rd.direct(numDirect - 4) << 4;
          rep0 += revDecode(ALIGN, 4);
        }
        if (rep0 === 0xFFFFFFFF) break;
      } else rep0 = posSlot;
      state = state < 7 ? 7 : 10;
    }
    for (let i = 0; i < len; i++) out[nowPos + i] = out[nowPos + i - rep0 - 1];
    nowPos += len;
    prevByte = out[nowPos - 1];
  }
  return out;
}

/* ================= 注册操作 ================= */
register({
  id: "buddha",
  cat: "cn",
  name: "与佛论禅 / 佛曰",
  desc: "解「佛曰：」「如是我闻：」密文。原站真实算法是 AES-256-CBC + 佛字表（不是 Base64 替换）：V1 每字 1 字节、V2 先 7z 再加密。可反向生成。",
  tags: ["ctf", "hot", "decode"],
  defaultDir: "decode",
  params: [
    {
      key: "version", label: "版本", type: "select", default: "auto",
      options: [
        { value: "auto", label: "自动（按开头前缀判断）" },
        { value: "1", label: "佛曰 V1（UTF-16LE + AES）" },
        { value: "2", label: "如是我闻 V2（7z + AES）" },
      ],
    },
  ],
  detect(t) {
    const v = detectBuddha(t);
    if (v) return 0.97;
    if (/佛曰|如是我闻/.test(String(t || "").slice(0, 40))) return 0.6;
    return 0;
  },
  decode(t, p) {
    const r = decodeBuddha(t, { version: p.version === "auto" ? "" : p.version });
    return [
      r.text,
      "",
      `—— V${r.version}（${r.version === 1 ? "佛曰 · UTF-16LE + AES-256-CBC" : "如是我闻 · 7z(LZMA1) + AES-256-CBC"}），密文 ${r.bytes} 字节 → 明文 ${r.plainBytes} 字节`,
    ].join("\n");
  },
  encode(t, p) {
    const ver = p.version === "2" ? 2 : 1;
    const out = encodeBuddha(t, { version: ver });
    return [
      out,
      "",
      `—— V${ver}（${ver === 1 ? "佛曰" : "如是我闻"}），原文 ${t.length} 字符 → 密文 ${out.length} 字符` +
      (ver === 1 ? "；V1 每次结果不同（≥0x80 的字节会插随机关键字），都能解回原文" : ""),
    ].join("\n");
  },
});
