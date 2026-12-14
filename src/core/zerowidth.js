/*
 * zerowidth.js — 零宽字符隐写（作者：圆肖）
 *
 * 算法对齐 330k/misc_tools 的 unicode_steganography
 * （Kei Misawa, 2015-2016, MIT）：https://330k.github.io/misc_tools/unicode_steganography.html
 *
 * 原实现是「把码元当基数 N 的数字串」：
 *   · 默认字符集 U+200C(0) U+200D(1) U+202C(2) U+FEFF(3)，N = 4
 *   · 文本模式：每个 UTF-16 码元 → 4 进制补 8 位 → 8 个零宽字符
 *   · 二进制模式：每个字节    → 4 进制补 4 位 → 4 个零宽字符
 *   · 解码时先按出现顺序取出零宽字符（字符集外的零宽直接丢弃），再按固定宽度切块
 *     parseInt(chunk, N)，所以「顺序」比「位置」重要，不需要知道原文怎么打散。
 *
 * 旧版问题是只按 2 进制比特串处理：把 U+200C / U+200D 都映射成 1，
 * 且 U+202C 根本不在表里，遇到 330k 的产物必然解不出。
 *
 * 这里除了兼容原算法，还多做两件事：
 *   1) 自动探测：字符集（预设 / 出现顺序 / 码点序 / 全排列）× 宽度（字节模式 / 文本模式）
 *      全部试一遍，按「可读性 + UTF-8 合法性 + 特征词」打分取最优，用户不用猜参数；
 *   2) 反向编码：把隐藏内容重新嵌进载体文本，生成同格式的零宽密文。
 */
import { strBytes, bytesStr, hexOf, printableRatio } from "./util.js";

/* 全部「看不见」的 Unicode 格式字符。既要能提取，也要能从正文里剔干净。 */
export const ZW_ALL = new Set([
  "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",
  "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
  "\u2060", "\u2061", "\u2062", "\u2063", "\u2064",
  "\u2066", "\u2067", "\u2068", "\u2069",
  "\ufeff", "\u180e", "\u061c",
]);

/* 常见字符集。顺序即 0..N-1 的编号，不能随意调。 */
export const ZW_SETS = [
  { key: "k330",  chars: "\u200c\u200d\u202c\ufeff", name: "330k 默认（ZWNJ ZWJ PDF BOM）" },
  { key: "zwsp4", chars: "\u200b\u200c\u200d\u2060", name: "ZWSP ZWNJ ZWJ WJ" },
  { key: "zws4",  chars: "\u200b\u200c\u200d\ufeff", name: "ZWSP ZWNJ ZWJ BOM" },
  { key: "lrm4",  chars: "\u200b\u200c\u200d\u200e", name: "ZWSP ZWNJ ZWJ LRM" },
  { key: "b2zwsp", chars: "\u200b\u200c", name: "2 字符：ZWSP=0 ZWNJ=1" },
  { key: "b2zwj",  chars: "\u200b\u200d", name: "2 字符：ZWSP=0 ZWJ=1" },
  { key: "b2nd",   chars: "\u200c\u200d", name: "2 字符：ZWNJ=0 ZWJ=1" },
  { key: "b2bom",  chars: "\u200b\ufeff", name: "2 字符：ZWSP=0 BOM=1" },
  /* 2025 新生赛常见：五个零宽字符直接当 5 进制用（NewStar / 青岑「前有文字，所以搜索很有用」） */
  { key: "nsw5",   chars: "\u200b\u200c\u200d\u200e\ufeff", name: "5 字符：ZWSP ZWNJ ZWJ LRM BOM" },
  { key: "nsw5b",  chars: "\u200b\u200c\u200d\u2060\ufeff", name: "5 字符：ZWSP ZWNJ ZWJ WJ BOM" },
  { key: "t3",     chars: "\u200c\u200d\u200e", name: "3 字符：ZWNJ ZWJ LRM" },
  { key: "t3b",    chars: "\u200b\u200c\u200d", name: "3 字符：ZWSP ZWNJ ZWJ" },
];

const SET_BY_KEY = new Map(ZW_SETS.map((s) => [s.key, s]));

/* ---------------- 基础工具 ---------------- */

/** 按出现顺序取出零宽字符（含重复），同时给出剔除零宽后的正文 */
export function splitZeroWidth(text) {
  const seq = [];
  let body = "";
  for (const ch of text) {
    if (ZW_ALL.has(ch)) seq.push(ch);
    else body += ch;
  }
  return { seq, body, uniq: [...new Set(seq)] };
}

/** 只保留字符集内的字符，映射成数字（对齐原实现：集合外字符直接丢弃） */
function toDigits(seq, chars) {
  const map = new Map(chars.map((c, i) => [c, i]));
  const out = [];
  for (const c of seq) {
    const v = map.get(c);
    if (v !== undefined) out.push(v);
  }
  return out;
}

/** 某个基数下的解码配置：字节宽度 / 文本宽度，2 进制补 LSB 与 7 位变体 */
function configsFor(radix) {
  const lg = Math.log2(radix);
  const bw = Math.ceil(8 / lg);
  const tw = Math.ceil(16 / lg);
  const list = [
    { mode: "byte", width: bw, label: `${bw} 位/字节` },
    { mode: "text", width: tw, label: `${tw} 位/UTF-16 码元` },
  ];
  // LSB 优先与 7 位 ASCII 只对真正的 2 进制成立；
  // 对 4 进制套移位会把数据读成「看起来可打印但完全错位」的假明文。
  if (radix === 2) {
    list.push({ mode: "byte", width: 8, msb: false, label: "8 位/字节 LSB 优先" });
    list.push({ mode: "byte", width: 7, label: "7 位/ASCII" });
  }
  return list;
}

/** 按固定宽度把数字串还原成码元 */
function decodeOne(digits, radix, cfg) {
  const { width, mode, msb } = cfg;
  const n = Math.floor(digits.length / width);
  if (n <= 0) return null;

  if (mode === "text") {
    const units = [];
    for (let i = 0; i < n; i++) {
      let v = 0;
      for (let j = 0; j < width; j++) v = v * radix + digits[i * width + j];
      if (v > 0xffff) return null;
      units.push(v);
    }
    let text = "";
    for (let i = 0; i < units.length; i += 4096) {
      text += String.fromCharCode.apply(null, units.slice(i, i + 4096));
    }
    return { mode, width, text, unitCount: units.length };
  }

  const bytes = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    let v = 0;
    if (msb === false) {
      // 只有 radix=2 会走到这里：按位从低位起拼
      for (let j = 0; j < width; j++) v |= digits[i * width + j] << j;
    } else {
      // 通用进位拼接。radix=2 时等价于 MSB 优先移位，
      // radix=4 时必须这样算（原实现误用移位，4 进制数据全废）。
      for (let j = 0; j < width; j++) v = v * radix + digits[i * width + j];
    }
    if (v > 255) return null;
    bytes[i] = v;
  }
  return { mode, width, bytes, text: bytesStr(bytes), byteCount: n };
}

/* ---------------- 打分 ---------------- */

/* 只认真正的标志词。原来还带一条 [A-Za-z0-9+/=]{8,} 分支，
 * 结果任何 8 位乱码都能蹭到「疑似 Base64」的加分，把错误候选顶上去。 */
const FLAG_RE = /\b(?:flag|ctf|key|pwd|passwd|password|secret|token)\s*[:\[]{]/i;
const WORD_RE = /\b(?:the|and|this|that|with|from|your|have|are|not|you|for|but|all|can|will|secret|hidden|message|password|flag|http|www)\b/gi;
/* 连续符号堆、开头的符号：真文本几乎不会出现，乱码常见 */
const JUNK_RE = /[|}{`^~\\*<>]{2,}|^[|}{`^~\\*<>\]]|[|}{`^~\\*<>\]]$/;

/** 文本可读性：可打印率高、乱码与控制符少、有词间空格与特征词 */
function scoreText(s) {
  if (!s || !s.length) return -9;
  let good = 0, bad = 0, ctrl = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (c === 9 || c === 10 || c === 13 || c === 32) { good++; continue; }
    if (c >= 0x21 && c < 0x7f) { good++; continue; }
    if (c >= 0x4e00 && c <= 0x9fff) { good += 1.15; continue; }
    if (c >= 0x3000 && c <= 0x30ff) { good += 1.0; continue; }
    if (c >= 0xa0 && c <= 0x2fff) { good += 0.65; continue; }
    // 孤立代理项 / 替换符 / C0 控制符：几乎必然是解错了
    if (c === 0xfffd || c < 0x20 || (c >= 0x7f && c < 0xa0) || (c >= 0xd800 && c <= 0xdfff)) { ctrl++; continue; }
    bad++;
  }
  const total = good + bad + ctrl || 1;
  let s2 = (good / total) * 2;
  s2 -= Math.min(1.6, (ctrl / total) * 4.5);
  s2 -= Math.min(0.6, (bad / total) * 1.2);

  if (FLAG_RE.test(s)) s2 += 0.55;
  const words = (s.match(WORD_RE) || []).length;
  if (words) s2 += Math.min(0.5, words / 12);
  if (/^[\x20-\x7e\u4e00-\u9fff\u3000-\u30ff\s]+$/.test(s)) s2 += 0.25;

  /* 词间空格是区分「真文本」和「全可打印乱码」最有效的一招：
   * 乱码可以全是可打印字符，但几乎不会在该有的位置出现空格。 */
  const spaces = (s.match(/ /g) || []).length;
  const ratio = spaces / s.length;
  if (s.length >= 12 && spaces >= 1 && ratio <= 0.4) s2 += 0.45;
  else if (ratio > 0.4) s2 -= 0.35;

  // 空格切出来的词里，长度≥2 且带元音/汉字的比例
  const parts = s.split(/[\s\u3000]+/).filter((w) => w.length >= 1);
  if (parts.length >= 2) {
    const real = parts.filter((w) => /[A-Za-z\u4e00-\u9fff]{2,}/.test(w) && /[aeiouAEIOU\u4e00-\u9fff]/.test(w)).length;
    s2 += Math.min(0.45, (real / parts.length) * 0.45);
  }
  if (JUNK_RE.test(s)) s2 -= 0.4;

  /* 下面三项专门压制「全可打印但没人这么写」的乱码：
   * 错位的密文往往每个字节都落在 0x20~0x7E，可打印率满分，
   * 但字母大小写乱跳、元音稀少、标点密度高得离谱。 */
  let letters = 0, flips = 0, prevCase = 0, vowels = 0;
  for (const ch of s) {
    const isU = ch >= "A" && ch <= "Z";
    const isL = ch >= "a" && ch <= "z";
    if (!isU && !isL) { prevCase = 0; continue; }
    letters++;
    if ("aeiouAEIOU".includes(ch)) vowels++;
    const c = isU ? 1 : 2;
    if (prevCase && c !== prevCase) flips++;
    prevCase = c;
  }
  if (letters >= 8) {
    const flipRate = flips / letters;          // 正常英文约 0.05~0.15
    if (flipRate > 0.25) s2 -= Math.min(1.6, (flipRate - 0.25) * 3.2);
    const vr = vowels / letters;               // 正常英文约 0.35~0.45
    if (vr >= 0.18 && vr <= 0.62) s2 += 0.35;
    else if (vr < 0.10) s2 -= 0.45;
  }
  const punct = (s.match(/[^\w\s\u4e00-\u9fff]/g) || []).length;
  const punctRate = punct / s.length;          // 正常文本约 0.03~0.12
  if (punctRate > 0.18) s2 -= Math.min(1.2, (punctRate - 0.18) * 3);

  /* 字母连续段（词）的平均长度。错位密文常出现「单个字母被标点/数字隔开」，
   * 例如 U%U0U'U8U —— 看着有空格有字母，但根本没有词。 */
  const runs = s.match(/[A-Za-z\u4e00-\u9fff]+/g) || [];
  if (runs.length >= 3) {
    const avg = runs.reduce((a, w) => a + w.length, 0) / runs.length;
    if (avg < 2.2) s2 -= 0.85;
    else if (avg < 2.8) s2 -= 0.35;
  }

  /* 整串制表符/换行：0x09 / 0x0A 在「可打印」定义里是放行的（多行文本需要），
   * 但错位解出来的 0x09 序列会靠这一点伪装成「合法文本」。按占比线性重罚。 */
  const tabs = (s.match(/[\t]/g) || []).length;
  if (s.length >= 8 && tabs / s.length > 0.15) s2 -= Math.min(3, (tabs / s.length) * 3.2);

  return s2;
}

/** 二进制输出：先看 UTF-8 是否严格合法（这是最强的正确信号） */
function scoreBytes(bytes) {
  if (!bytes || !bytes.length) return -9;
  let s = printableRatio(bytes) * 1.4;
  let text = "";
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    s += 0.55;
  } catch {
    s -= 1.1;               // 不是合法 UTF-8，基本可判定为错位
    text = bytesStr(bytes);
  }
  s += scoreText(text) * 0.6;
  return s;
}

/* ---------------- 候选枚举 ---------------- */

function permutations(arr) {
  if (arr.length <= 1) return [arr];
  const out = [];
  arr.forEach((c, i) => {
    const rest = arr.slice(0, i).concat(arr.slice(i + 1));
    for (const p of permutations(rest)) out.push([c, ...p]);
  });
  return out;
}

function candidateSets(uniq, opts, seqCount) {
  const out = [];
  const seen = new Set();
  const push = (chars, name, key) => {
    if (!chars || chars.length < 2) return;
    const id = chars;
    if (seen.has(id)) return;
    seen.add(id);
    out.push({ key, name, chars: Array.from(chars) });
  };

  const forced = opts.charset && opts.charset !== "auto" && opts.charset !== "order"
    ? SET_BY_KEY.get(opts.charset) : null;
  if (forced) { push(forced.chars, forced.name, forced.key); return out; }

  if (opts.charset === "order") {
    const n = Math.min(4, uniq.length);
    if (n >= 2) push(uniq.slice(0, n).join(""), `出现顺序前 ${n} 种`, "order");
    return out;
  }

  // 1) 预设字符集（原站默认排最前，命中即最优）
  for (const s of ZW_SETS) push(s.chars, s.name, s.key);

  // 2) 按出现顺序取前 N 种（用户自定义集合时最常见的落点）
  for (let n = 2; n <= Math.min(4, uniq.length); n++) {
    push(uniq.slice(0, n).join(""), `出现顺序前 ${n} 种`, "order" + n);
  }

  // 3) 按码点升序
  if (uniq.length >= 2) {
    const sorted = [...uniq].sort((a, b) => a.codePointAt(0) - b.codePointAt(0));
    for (let n = 2; n <= Math.min(4, sorted.length); n++) {
      push(sorted.slice(0, n).join(""), `码点升序前 ${n} 种`, "sorted" + n);
    }
  }

  // 4) 全排列（只在样本不大时做，防长文本卡顿）
  if (uniq.length >= 3 && uniq.length <= 4 && seqCount <= 40000) {
    for (const p of permutations(uniq.slice(0, 4))) {
      push(p.join(""), "排列 " + p.map((c) => "U+" + c.codePointAt(0).toString(16).toUpperCase()).join(" "), "perm");
    }
  }
  return out;
}

/* ---------------- 候选先验 ---------------- */

/**
 * 语言模型之外的结构性证据。两条最硬的：
 *   · 覆盖率 —— 正确的字符集一定会用掉绝大部分零宽字符；只认 2 种却丢掉另外 2 种，
 *     说明那只是把 4 进制数据当 2 进制读出来的假明文；
 *   · 预设先验 —— 330k 的 ZWNJ/ZWJ/PDF/BOM 是绝对主流，等分时应该它赢。
 */
function priorBonus(set, cfg, coverage) {
  let b = Math.max(-0.9, Math.min(0.45, (coverage - 0.7) * 1.4));
  if (set.key === "k330") b += 0.35;
  else if (set.key === "zwsp4" || set.key === "zws4" || set.key === "lrm4") b += 0.2;
  else if (String(set.key || "").startsWith("b2")) b += 0.05;
  if (set.key === "perm") b -= 0.35;  // 全排列属于「试出来的」，等分时让位于预设
  if (cfg.width === 7) b -= 0.3;      // 7 位 ASCII 是冷门做法，且极易误判
  if (cfg.msb === false) b -= 0.25;   // LSB 优先同理
  return b;
}

/* ---------------- 对外：解码 ---------------- */

/**
 * @param {string} text 含零宽字符的文本
 * @param {{charset?:string, mode?:string}} opts
 *   charset: auto | order | k330 | zwsp4 | zws4 | lrm4 | b2zwsp | b2zwj | b2nd | b2bom
 *   mode:    auto | text | binary
 */
export function decodeZeroWidth(text, opts = {}) {
  const { seq, body, uniq } = splitZeroWidth(text);
  if (!seq.length) {
    return { ok: false, reason: "没发现零宽字符（U+200B~200F / U+202A~202E / U+2060~2069 / U+FEFF / U+180E / U+061C）", body };
  }

  const sets = candidateSets(uniq, opts, seq.length);
  const results = [];

  for (const set of sets) {
    const digits = toDigits(seq, set.chars);
    if (digits.length < 4) continue;
    const radix = set.chars.length;
    const coverage = digits.length / seq.length;
    for (const cfg of configsFor(radix)) {
      if (opts.mode === "text" && cfg.mode !== "text") continue;
      if (opts.mode === "binary" && cfg.mode !== "byte") continue;
      if (digits.length < cfg.width) continue;
      const dec = decodeOne(digits, radix, cfg);
      if (!dec) continue;
      const score = dec.mode === "text" ? scoreText(dec.text) : scoreBytes(dec.bytes);
      const bonus = priorBonus(set, cfg, coverage);
      results.push({
        setKey: set.key,
        setName: set.name,
        chars: set.chars,
        radix,
        mode: dec.mode,
        width: dec.width,
        label: cfg.label,
        text: dec.text,
        bytes: dec.bytes || strBytes(dec.text),
        unitCount: dec.unitCount || 0,
        byteCount: dec.byteCount || 0,
        coverage,
        score,
        bonus,
        rank: score + bonus,
      });
    }
  }

  if (!results.length) {
    return {
      ok: false,
      reason: `提取到 ${seq.length} 个零宽字符，但不足以组成任何候选（可能是片段或字符集未知）`,
      seqCount: seq.length, uniq, body,
    };
  }

  results.sort((a, b) => b.rank - a.rank);
  return {
    ok: true,
    seqCount: seq.length,
    uniq,
    body,
    candidates: results.slice(0, 6),
    top: results[0],
    count: results.length,
  };
}

/* ---------------- 对外：编码 ---------------- */

/**
 * @param {string} hidden 要藏的内容
 * @param {{charset?:string, mode?:string, carrier?:string}} opts
 *   mode: text（8 位/UTF-16 码元，原站默认）| binary（4 位/字节）
 */
export function encodeZeroWidth(hidden, opts = {}) {
  const set = SET_BY_KEY.get(opts.charset) || ZW_SETS[0];
  const radix = set.chars.length;
  const mode = opts.mode === "binary" ? "binary" : "text";
  const width = mode === "text" ? Math.ceil(16 / Math.log2(radix)) : Math.ceil(8 / Math.log2(radix));

  let zw = "";
  const enc = (v) => {
    let s = v.toString(radix);
    while (s.length < width) s = "0" + s;
    s = s.slice(-width);
    for (const d of s) zw += set.chars[parseInt(d, 10)];
  };

  if (mode === "text") {
    for (let i = 0; i < hidden.length; i++) enc(hidden.charCodeAt(i));
  } else {
    for (const b of strBytes(hidden)) enc(b);
  }

  const carrier = String(opts.carrier || "");
  if (!carrier) return zw;

  // 均匀插入：解码只看零宽的出现顺序，与落点无关，
  // 所以这里按块平均铺进载体即可（原站用 Math.random 洗牌，不可复现）。
  const chunks = [];
  for (let i = 0; i < zw.length; i += width) chunks.push(zw.slice(i, i + width));
  const carriers = Array.from(carrier);
  const per = Math.max(1, Math.ceil(chunks.length / Math.max(1, carriers.length)));
  let out = "", k = 0;
  for (const ch of carriers) {
    out += ch;
    for (let i = 0; i < per && k < chunks.length; i++) out += chunks[k++];
  }
  while (k < chunks.length) out += chunks[k++];
  return out;
}

/* ---------------- 对外：报告 ---------------- */

function fmtBytesPreview(bytes, limit = 800) {
  const text = bytesStr(bytes);
  if (text && /^[\x09\x0a\x0d\x20-\x7e\u4e00-\u9fff\u3000-\u30ff]*$/.test(text.slice(0, limit))) {
    return text.slice(0, limit);
  }
  return hexOf(bytes.subarray(0, 256), " ") + (bytes.length > 256 ? `\n…共 ${bytes.length} 字节` : "");
}

/**
 * 把 decodeZeroWidth 的结果排成给人看的文本。
 * @param {{info?:boolean, out?:string, keep?:boolean}} opts
 */
export function formatZeroWidthReport(r, opts = {}) {
  if (!r || !r.ok) {
    return [
      "零宽字符隐写 · 未解出",
      "",
      r?.reason || "没有可提取的零宽字符。",
      r?.seqCount ? `零宽字符 ${r.seqCount} 个，种类：${(r.uniq || []).map((c) => "U+" + c.codePointAt(0).toString(16).toUpperCase()).join(" ")}` : "",
    ].filter(Boolean).join("\n");
  }

  const top = r.top;
  const fmt = opts.out || "auto";
  let outText;
  if (fmt === "hex") outText = hexOf(top.bytes, " ") || "（空）";
  else if (fmt === "base64") {
    let s = "";
    const bin = top.bytes;
    for (let i = 0; i < bin.length; i += 3) {
      const a = bin[i], b = bin[i + 1], c = bin[i + 2];
      s += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[(a >> 2) & 63];
      s += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[((a & 3) << 4) | ((b || 0) >> 4) & 15];
      s += b === undefined ? "=" : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[((b & 15) << 2) | ((c || 0) >> 6) & 3];
      s += c === undefined ? "=" : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[c & 63];
    }
    outText = s || "（空）";
  } else {
    outText = top.mode === "text" ? top.text : fmtBytesPreview(top.bytes);
  }

  const lines = [];
  if (opts.info !== false) {
    lines.push(
      `零宽字符 ${r.seqCount} 个 · ${r.uniq.length} 种（${r.uniq.map((c) => "U+" + c.codePointAt(0).toString(16).toUpperCase()).join(" ")}）`,
      `字符集：${top.setName}（${top.radix} 进制） · ${top.mode === "text" ? "文本模式" : "二进制模式"} ${top.label} · 得分 ${top.rank.toFixed(2)}`,
      `覆盖率 ${(top.coverage * 100).toFixed(0)}%（${top.radix} 种字符解释了 ${top.radix} 类零宽中的主要部分）`,
    );
    const others = r.candidates.slice(1, 4).filter((c) => c.rank > top.rank - 0.8);
    if (others.length) {
      lines.push("备选：" + others.map((c) => `${c.setKey}/${c.mode}${c.width}（${c.rank.toFixed(2)}）`).join(" · "));
    }
    lines.push("");
  }
  lines.push(outText);
  if (opts.keep && r.body && r.body.trim()) {
    lines.push("", "— 剔除零宽后的正文 —", r.body.trim().slice(0, 600));
  }
  return lines.join("\n");
}
