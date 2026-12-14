/*
 * solver.js — 古典密码自动求解引擎（无密钥、无人工参数）
 *
 * 设计目标：给一段密文，自己判断它是什么、自己求出密钥/位移、按可信度排序。
 * 覆盖：凯撒 / 仿射 / Atbash / ROT47 / 单表替换（模拟退火）/ 维吉尼亚（卡西斯基 +
 *       Friedman + 逐列频率）/ Beaufort / Variant Beaufort / 栅栏 / 列转置 /
 *       键盘位移 / QWERTY 错位。
 *
 * 评分模型：字母频率对数似然 + 常见二元/三元组命中率，归一化到 0..1。
 * 纯 CPU、纯同步，输入超过 3000 字符时只取前 3000 参与打分（求解仍作用于全文）。
 */
import { strBytes } from "./util.js";

/* ---------------- 语言模型 ---------------- */

const FREQ = {
  a: 0.0817, b: 0.0149, c: 0.0278, d: 0.0425, e: 0.1270, f: 0.0223, g: 0.0202,
  h: 0.0609, i: 0.0697, j: 0.0015, k: 0.0077, l: 0.0403, m: 0.0241, n: 0.0675,
  o: 0.0751, p: 0.0193, q: 0.0009, r: 0.0599, s: 0.0633, t: 0.0906, u: 0.0276,
  v: 0.0098, w: 0.0236, x: 0.0015, y: 0.0197, z: 0.0007,
};

const BIGRAMS = new Set(("th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly na nc et ut ss so rs un lo wa ge ie wh ee wi em ad ol rt po we th he in").split(" "));

const TRIGRAMS = new Set(("the and ing ion tio ent ati for her ter hat tha ere ate his con res ver all ons nee nce men ith ted ers pro thi was eth amp ill com est eas per sta not you are but").split(" "));

const STOPWORDS = /\b(the|and|that|this|with|from|have|which|there|their|would|could|about|into|than|then|them|these|those|been|being|were|will|shall|not|you|your|for|are|his|her|its|was|has|had|our|out|all|any|can|one|two|who|how|why|what|when|where|flag|ctf)\b/gi;

/* 高频英文词表：用于「词典命中率」，是区分明文与乱码最有效的单一特征 */
const WORDS = new Set(("the of and to in a is that it for you was with on as have but be they at this from or one had by not what all were we when your can said there use an each which she do how their if will up other about out many then them these so some her would make like him into time has look two more write go see number no way could people my than first water been call who its now find long down day did get come made may part over new sound take only little work know place year live me back give most very after thing our just name good sentence man think say great where help through much before line right too mean old any same tell boy follow came want show also around form three small set put end does another well large must big even such because turn here why ask went men read need land different home us move try kind hand picture again change off play spell air away animal house point page letter mother answer found study still learn should world high every near add food between own below country plant last school father keep tree never start city earth eye light thought head under story saw left few while along might close something seem next hard open example begin life always those both paper together got group often run important until children side feet car mile night walk white sea began grow took river four carry state once book hear stop without second later miss idea enough eat face watch far really almost let above girl sometimes mountain cut young soon list song being leave family it's don't that's there's what's let's i'm you're we're they're isn't aren't wasn't weren't haven't hasn't doesn't didn't won't wouldn't couldn't shouldn't can't mustn't").split(/\s+/));

const AVGLOG_RANDOM = Math.log(1 / 26);   // −3.258
const AVGLOG_ENGLISH = -2.90;             // 自然英文的逐字母平均对数似然

function lettersOf(s) {
  const out = [];
  for (const ch of s) {
    const c = ch.charCodeAt(0);
    if (c >= 65 && c <= 90) out.push(ch.toLowerCase());
    else if (c >= 97 && c <= 122) out.push(ch);
  }
  return out;
}

/** 只算字母频率的快速评分，供退火内循环使用 */
export function quickScore(s) {
  const ls = lettersOf(s.length > 2000 ? s.slice(0, 2000) : s);
  const n = ls.length;
  if (n < 6) return 0;
  const cnt = new Map();
  for (const c of ls) cnt.set(c, (cnt.get(c) || 0) + 1);
  const denom = n + 13;
  let sum = 0;
  for (let i = 97; i <= 122; i++) {
    const c = cnt.get(String.fromCharCode(i)) || 0;
    sum += c * Math.log((c + 0.5) / denom);
  }
  return sum / n;
}

/**
 * 完整评分 0..1。
 * 逐字母频率似然在随机(−3.258)与英文(−2.90)之间只有 0.36 的跨度，单靠它会把
 * 「字母恰好集中在高频区」的符号乱码判高，所以这里以 词表命中 + 三元组 为主，
 * 词频似然只作辅助，并用「非字母占比闸门」压制符号串。
 */
export function englishScore(s) {
  const src = s.length > 3000 ? s.slice(0, 3000) : s;
  const ls = lettersOf(src);
  const nL = ls.length;
  if (nL < 4) return 0;

  /* 闸门：可打印文本里英文字母应占多数，符号型乱码在这里被压下去 */
  let visible = 0;
  for (const ch of src) if (!/\s/.test(ch)) visible++;
  const letterRatio = Math.min(1, nL / Math.max(visible, 1));
  const gate = 0.35 + 0.65 * letterRatio;

  /* 词频契合度：d=1 是自然英文的最佳点。d>1 表示分布「过度集中」
     （典型的 base64 / 置换串会让高频字母堆叠），必须回落而不是给满分。 */
  const avgLog = quickScore(src);
  let d = (avgLog - AVGLOG_RANDOM) / (AVGLOG_ENGLISH - AVGLOG_RANDOM);
  d = d > 1 ? Math.max(0, 1 - (d - 1) * 0.85) : Math.max(0, d);
  const freqFit = Math.pow(d, 1.5);

  const low = src.toLowerCase().replace(/[^a-z]/g, "");
  let bg = 0, bgTotal = 0;
  for (let i = 0; i + 1 < low.length; i++, bgTotal++) if (BIGRAMS.has(low.slice(i, i + 2))) bg++;
  let tg = 0, tgTotal = 0;
  for (let i = 0; i + 2 < low.length; i++, tgTotal++) if (TRIGRAMS.has(low.slice(i, i + 3))) tg++;
  const bgNorm = bgTotal >= 8 ? Math.min(1, (bg / bgTotal) / 0.34) : 0;
  const tgNorm = tgTotal >= 6 ? Math.min(1, (tg / tgTotal) / 0.16) : 0;

  /* 词典命中率（带平滑，避免两三个词时全部命中即满分）。
     这是唯一不会被「高自由度解法过拟合」骗到的指标：自由度越高（如维吉尼亚），
     越容易凑出 bigram 通顺但整词全错的伪解，而真解一定有完整英文词。 */
  const words = src.toLowerCase().match(/[a-z]{2,}/g) || [];
  const hit = words.filter((w) => WORDS.has(w)).length;
  const wordHit = words.length ? (hit + 0.4) / (words.length + 1.0) : 0;
  const spaced = words.length >= 3 && /\s/.test(src);

  let raw;
  if (spaced) raw = 0.52 * wordHit + 0.22 * tgNorm + 0.14 * bgNorm + 0.12 * freqFit;
  else raw = 0.36 * tgNorm + 0.30 * bgNorm + 0.34 * freqFit;

  let score = raw * gate;

  /* 无空格的长字母串不是自然英文。base64 / 替换表 / 转置结果都长这样：
     bigram 命中率可能接近英文，但没有词边界，必须在这里压下去。 */
  if (!spaced && nL >= 25) score *= 0.5;
  if (nL < 20) score *= 0.78 + nL / 90;      // 短样本降权，减少偶然命中
  return Math.max(0, Math.min(1, score));
}

/** 完整英文词命中率：用于判断「是否真的解出了明文」，抗过拟合 */
export function wordHitRate(s) {
  const words = String(s).toLowerCase().match(/[a-z]{2,}/g) || [];
  if (!words.length) return 0;
  return words.filter((w) => WORDS.has(w)).length / words.length;
}

/** 提取 flag 形态字符串 */
export function extractFlags(s) {
  const out = new Set();
  const re = /[A-Za-z0-9_]{2,20}\{[^}\r\n]{2,80}\}/g;
  let m;
  while ((m = re.exec(s))) out.add(m[0]);
  return [...out];
}

/** 综合排序分：语言模型 + flag 命中 + 可打印率 */
export function rankScore(text, crib = "") {
  /* 中文正文不走英文语言模型：汉字本身就是强可读信号，直接给高可信度 */
  const chars = [...text];
  const cjk = chars.filter((c) => /[\u4e00-\u9fff]/.test(c)).length;
  let s;
  if (chars.length && cjk / chars.length > 0.3) {
    s = 0.65 + 0.25 * (cjk / chars.length);
  } else {
    s = englishScore(text);
  }
  if (/flag\s*\{/i.test(text)) s = Math.min(1, s + 0.55);
  else if (extractFlags(text).length) s = Math.min(1, s + 0.30);
  if (crib) {
    try { if (new RegExp(crib, "i").test(text)) s = Math.min(1, s + 0.30); } catch { /* 忽略非法正则 */ }
  }
  const bytes = strBytes(text);
  let ok = 0;
  for (const b of bytes) if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127)) ok++;
  const pr = bytes.length ? ok / bytes.length : 0;
  // 可打印率只作门槛：不可打印说明解错了要压制，可打印本身不再额外奖励
  return s * (pr > 0.95 ? 1 : (pr / 0.95) * 0.9);
}

/* ---------------- 字母表变换基础 ---------------- */

const A2Z = "abcdefghijklmnopqrstuvwxyz";

function mapLetters(t, fn) {
  let out = "";
  for (const ch of t) {
    const c = ch.charCodeAt(0);
    if (c >= 65 && c <= 90) out += fn(String.fromCharCode(c).toLowerCase()).toUpperCase();
    else if (c >= 97 && c <= 122) out += fn(ch);
    else out += ch;
  }
  return out;
}

function shiftOne(ch, n) {
  const i = ch.charCodeAt(0) - 97;
  return A2Z[((i + n) % 26 + 26) % 26];
}

/* ---------------- 凯撒 ---------------- */

export function caesarSolve(t, crib = "") {
  const rows = [];
  for (let n = 0; n < 26; n++) {
    const txt = mapLetters(t, (c) => shiftOne(c, -n));
    rows.push({ shift: n, key: n, text: txt, score: rankScore(txt, crib), kind: "凯撒", path: `凯撒 位移 -${n}` });
  }
  rows.sort((a, b) => b.score - a.score);
  return rows;
}

/* ---------------- 仿射 ---------------- */

const COPRIME = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25];
function modInv(a) { for (let i = 1; i < 26; i++) if ((a * i) % 26 === 1) return i; return 1; }

export function affineSolve(t, crib = "") {
  const rows = [];
  for (const a of COPRIME) {
    const inv = modInv(a);
    for (let b = 0; b < 26; b++) {
      const txt = mapLetters(t, (c) => A2Z[((inv * (c.charCodeAt(0) - 97 - b)) % 26 + 26) % 26]);
      rows.push({ a, b, key: `${a},${b}`, text: txt, score: rankScore(txt, crib), kind: "仿射", path: `仿射 a=${a} b=${b}` });
    }
  }
  rows.sort((x, y) => y.score - x.score);
  return rows;
}

/* ---------------- Atbash / ROT47 ---------------- */

export function atbash(t) { return mapLetters(t, (c) => A2Z[25 - (c.charCodeAt(0) - 97)]); }

export function rot47(t) {
  return [...t].map((ch) => {
    const c = ch.charCodeAt(0);
    return c >= 33 && c <= 126 ? String.fromCharCode(33 + ((c - 33 + 47) % 94)) : ch;
  }).join("");
}

export function rotN(t, n) { return mapLetters(t, (c) => shiftOne(c, -n)); }

/* ---------------- 单表替换（模拟退火） ---------------- */

const EN_ORDER = "etaoinshrdlucmfwypvbgkjqxz";

function freqOrderGuess(t) {
  const cnt = new Map();
  for (const c of lettersOf(t)) cnt.set(c, (cnt.get(c) || 0) + 1);
  const sorted = [...cnt.entries()].sort((a, b) => b[1] - a[1]).map((x) => x[0]);
  const map = {};
  sorted.forEach((c, i) => { map[c] = EN_ORDER[i] || A2Z[i % 26]; });
  for (const c of A2Z) if (!map[c]) map[c] = A2Z[(A2Z.indexOf(c) + 13) % 26];
  return map;
}

function applyMap(t, map) {
  let out = "";
  for (const ch of t) {
    const c = ch.charCodeAt(0);
    if (c >= 65 && c <= 90) { const m = map[ch.toLowerCase()]; out += m ? m.toUpperCase() : ch; }
    else if (c >= 97 && c <= 122) { const m = map[ch]; out += m || ch; }
    else out += ch;
  }
  return out;
}

/** 退火专用评分：二元/三元组命中 + 词表命中。逐字母频率在此没有梯度，不能用作目标函数 */
function annealScore(s) {
  const low = s.toLowerCase().replace(/[^a-z]/g, "");
  if (low.length < 10) return 0;
  let bg = 0;
  for (let i = 0; i + 1 < low.length; i++) if (BIGRAMS.has(low.slice(i, i + 2))) bg++;
  let tg = 0;
  for (let i = 0; i + 2 < low.length; i++) if (TRIGRAMS.has(low.slice(i, i + 3))) tg++;
  const bgRate = bg / (low.length - 1);
  const tgRate = tg / Math.max(1, low.length - 2);
  const words = s.toLowerCase().match(/[a-z]{2,}/g) || [];
  const hit = words.filter((w) => WORDS.has(w)).length;
  const wh = words.length >= 2 ? hit / words.length : 0;
  /* 词长分布：英文词长集中在 2–8，出现超长词通常说明解错了 */
  let tooLong = 0;
  for (const w of words) if (w.length > 11) tooLong++;
  const longPenalty = words.length ? (tooLong / words.length) * 0.06 : 0;
  return bgRate * 0.45 + tgRate * 0.30 + wh * 0.25 - longPenalty;
}

/** 坐标上升：固定其余 25 个映射，穷举当前密文字母的 26 种去向，确定性收敛 */
function coordAscend(sample, map) {
  let cur = annealScore(applyMap(sample, map));
  for (let pass = 0; pass < 5; pass++) {
    let improved = false;
    for (let i = 0; i < 26; i++) {
      const c = A2Z[i];
      const old = map[c];
      let bestC = old, bestS = cur, bestMap = null;
      for (let j = 0; j < 26; j++) {
        const cand = A2Z[j];
        if (cand === old) continue;
        const other = A2Z.split("").find((k) => map[k] === cand);
        const nb = { ...map };
        nb[c] = cand;
        if (other && other !== c) nb[other] = old;
        const sc = annealScore(applyMap(sample, nb));
        if (sc > bestS + 1e-9) { bestS = sc; bestC = cand; bestMap = nb; }
      }
      if (bestMap) { map = bestMap; cur = bestS; improved = true; }
    }
    if (!improved) break;
  }
  return { map, score: cur };
}

/** 求单表替换映射，返回 {map,text,score}（退火初值 → 坐标上升精修 → 多次重启取最优） */
export function substitutionSolve(t, crib = "") {
  const sample = t.length > 600 ? t.slice(0, 600) : t;   // 退火只用样本，速度优先
  let best = null;
  const restarts = 4;
  for (let restart = 0; restart < restarts; restart++) {
    let map = freqOrderGuess(t);
    if (restart) {
      /* 其余轮次用确定性的不同置换做初始，避免随机不可复现 */
      const keys = A2Z.split("");
      for (let i = keys.length - 1; i > 0; i--) {
        const j = (i * (restart * 7 + 3) + 11) % (i + 1);
        [keys[i], keys[j]] = [keys[j], keys[i]];
      }
      map = {};
      keys.forEach((c, i) => { map[c] = A2Z[i]; });
    }
    /* 模拟退火：允许按温度接受劣解，跳出局部最优 */
    let cur = annealScore(applyMap(sample, map));
    let T = 0.03;
    for (let step = 0; step < 2000; step++) {
      const a = A2Z[Math.floor(Math.random() * 26)];
      const b = A2Z[Math.floor(Math.random() * 26)];
      T *= 0.997;
      if (a === b || map[a] === map[b]) continue;
      const nb = { ...map };
      [nb[a], nb[b]] = [nb[b], nb[a]];
      const sc = annealScore(applyMap(sample, nb));
      const delta = sc - cur;
      if (delta > 0 || Math.random() < Math.exp(delta / Math.max(T, 1e-5))) { map = nb; cur = sc; }
    }
    /* 精修：把退火留下的 1–2 个错位字母确定性锁死 */
    const refined = coordAscend(sample, map);
    const text = applyMap(t, refined.map);
    const full = rankScore(text, crib);
    if (!best || full > best.score) best = { map: refined.map, text, score: full };
  }
  return best;
}

/* ---------------- 维吉尼亚族 ---------------- */

function indexOfCoincidence(seq) {
  const n = seq.length;
  if (n < 2) return 0;
  const cnt = new Array(26).fill(0);
  for (const c of seq) cnt[c.charCodeAt(0) - 97]++;
  let s = 0;
  for (const c of cnt) s += c * (c - 1);
  return s / (n * (n - 1));
}

function friedmanKeyLen(seq) {
  const n = seq.length;
  if (n < 40) return null;
  const ic = indexOfCoincidence(seq);
  const k = (0.027 * n) / (ic * (n - 1) - 0.038 * n + 0.066);
  if (!isFinite(k) || k <= 0.2) return null;
  return Math.max(1, Math.min(30, Math.round(k)));
}

function kasiskiLengths(t) {
  const seq = lettersOf(t).join("");
  const gaps = new Map();
  for (let len = 3; len <= 5; len++) {
    const seen = new Map();
    for (let i = 0; i + len <= seq.length; i++) {
      const g = seq.slice(i, i + len);
      if (seen.has(g)) { const d = i - seen.get(g); if (d > 1 && d < 200) gaps.set(d, (gaps.get(d) || 0) + 1); }
      else seen.set(g, i);
    }
  }
  const votes = new Map();
  for (const [gap, n] of gaps) {
    for (let d = 2; d <= 24; d++) if (gap % d === 0) votes.set(d, (votes.get(d) || 0) + n);
  }
  return [...votes.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map((x) => x[0]);
}

/** 与英文频率分布的卡方距离（除以样本量，便于跨列比较），越小越像英文 */
function chiToEnglish(letters) {
  const n = letters.length;
  if (!n) return Infinity;
  const cnt = new Array(26).fill(0);
  for (const c of letters) cnt[c.charCodeAt(0) - 97]++;
  let chi = 0;
  for (let i = 0; i < 26; i++) {
    const exp = FREQ[A2Z[i]] * n;
    if (exp <= 0) continue;
    chi += (cnt[i] - exp) ** 2 / exp;
  }
  return chi / n;
}

/** 三种变体的单字母解算：x=密文字母序号, s=密钥字母序号 */
function colDecode(mode, x, s) {
  if (mode === "beaufort") return (s - x + 26) % 26;   // P = K − C
  if (mode === "variant") return (x + s) % 26;         // P = C + K
  return (x - s + 26) % 26;                            // P = C − K
}

/** 对给定密钥长度，逐列取卡方距离最小的密钥字母 */
function crackColumns(t, len, mode) {
  const letters = lettersOf(t);
  const cols = Array.from({ length: len }, () => []);
  letters.forEach((c, i) => cols[i % len].push(c.charCodeAt(0) - 97));
  let key = "";
  for (const col of cols) {
    let bestS = 0, bestChi = Infinity;
    for (let s = 0; s < 26; s++) {
      const shifted = col.map((x) => String.fromCharCode(97 + colDecode(mode, x, s)));
      const chi = chiToEnglish(shifted);
      if (chi < bestChi) { bestChi = chi; bestS = s; }
    }
    key += A2Z[bestS];
  }
  return key;
}

function vigenereDecode(t, key, mode) {
  const k = key.split("").map((c) => c.charCodeAt(0) - 97);
  let out = "", ki = 0;
  for (const ch of t) {
    const c = ch.charCodeAt(0);
    const up = c >= 65 && c <= 90, lo = c >= 97 && c <= 122;
    if (!up && !lo) { out += ch; continue; }
    const base = up ? 65 : 97;
    const v = colDecode(mode, c - base, k[ki % k.length]);
    out += String.fromCharCode(base + v);
    ki++;
  }
  return out;
}

/**
 * 两阶段破解维吉尼亚族：
 *   ① 逐列卡方给出初值密钥（快，但短列不准）
 *   ② 用整段语言模型做坐标上升精修（每轮固定其他位、枚举当前位 26 个字母，
 *      取整段评分最高者）——这一步能利用 bigram 与词表，把短样本文本的密钥救回来。
 */
function refineKey(t, key, mode, sample) {
  const tune = t.length > 1200 ? t.slice(0, 1200) : t;
  let best = rankScore(vigenereDecode(tune, key, mode), sample);
  let cur = key;
  for (let pass = 0; pass < 3; pass++) {
    let improved = false;
    for (let i = 0; i < cur.length; i++) {
      const old = cur[i];
      let bestC = old, bestS = best;
      for (let c = 0; c < 26; c++) {
        const ch = A2Z[c];
        if (ch === old) continue;
        const cand = cur.slice(0, i) + ch + cur.slice(i + 1);
        const sc = rankScore(vigenereDecode(tune, cand, mode), sample);
        if (sc > bestS + 1e-6) { bestS = sc; bestC = ch; }
      }
      if (bestC !== old) { cur = cur.slice(0, i) + bestC + cur.slice(i + 1); best = bestS; improved = true; }
    }
    if (!improved) break;
  }
  return cur;
}

export function vigenereSolve(t, crib = "") {
  const seq = lettersOf(t).join("");
  if (seq.length < 24) return [];

  const lens = new Set();
  const fr = friedmanKeyLen(seq);
  if (fr) lens.add(fr);
  for (const l of kasiskiLengths(t)) lens.add(l);
  for (let l = 2; l <= 12; l++) lens.add(l);
  const lenList = [...lens].filter((x) => x >= 1 && x <= 20);

  /* 阶段一：每(长度,变体)用卡方初值粗排 */
  const rough = [];
  for (const mode of ["vig", "beaufort", "variant"]) {
    for (const len of lenList) {
      const key = crackColumns(t, len, mode);
      const text = vigenereDecode(t, key, mode);
      rough.push({ key, keyLen: len, mode, text, score: rankScore(text, crib) });
    }
  }
  rough.sort((a, b) => b.score - a.score);

  /* 阶段二：只对粗排前若干名做坐标上升精修 */
  const refined = [];
  const seenKey = new Set();
  for (const r of rough.slice(0, 6)) {
    const key = refineKey(t, r.key, r.mode, crib);
    const tag = r.mode + key;
    if (seenKey.has(tag)) continue;
    seenKey.add(tag);
    const text = vigenereDecode(t, key, r.mode);
    refined.push({ key, keyLen: key.length, mode: r.mode, text, score: rankScore(text, crib) });
  }

  const all = [...refined, ...rough].filter((r, i, arr) =>
    arr.findIndex((x) => x.mode === r.mode && x.key === r.key) === i);

  return all.map((r) => ({
    key: r.key,
    keyLen: r.keyLen,
    mode: r.mode,
    text: r.text,
    score: r.score,
    kind: r.mode === "vig" ? "维吉尼亚" : r.mode === "beaufort" ? "Beaufort" : "Variant Beaufort",
    path: `${r.mode === "vig" ? "维吉尼亚" : r.mode === "beaufort" ? "Beaufort" : "Variant Beaufort"} 密钥=${r.key.toUpperCase()}`,
  })).sort((a, b) => b.score - a.score);
}

/* ---------------- 栅栏 / 转置 ---------------- */

function railDecode(t, rails) {
  if (rails < 2) return t;
  const n = t.length;
  const idx = new Array(n);
  let r = 0, dir = 1;
  for (let i = 0; i < n; i++) {
    idx[i] = r;
    if (r === 0) dir = 1;
    else if (r === rails - 1) dir = -1;
    r += dir;
  }
  const counts = new Array(rails).fill(0);
  for (let i = 0; i < n; i++) counts[idx[i]]++;
  const buckets = [];
  let off = 0;
  for (let k = 0; k < rails; k++) { buckets.push(t.slice(off, off + counts[k])); off += counts[k]; }
  const ptr = new Array(rails).fill(0);
  let out = "";
  for (let i = 0; i < n; i++) { const row = idx[i]; out += buckets[row][ptr[row]++]; }
  return out;
}

export function railFenceSolve(t, crib = "") {
  const rows = [];
  for (let r = 2; r <= 12; r++) {
    const text = railDecode(t, r);
    rows.push({ rails: r, key: r, text, score: rankScore(text, crib), kind: "栅栏", path: `栅栏 栏数=${r}` });
  }
  rows.sort((a, b) => b.score - a.score);
  return rows;
}

/** 列转置：按固定宽度读列 */
export function columnarSolve(t, crib = "") {
  const rows = [];
  for (let w = 2; w <= 12; w++) {
    const h = Math.ceil(t.length / w);
    let out = "";
    for (let x = 0; x < w; x++) for (let y = 0; y < h; y++) {
      const i = y * w + x;
      if (i < t.length) out += t[i];
    }
    rows.push({ width: w, key: w, text: out, score: rankScore(out, crib), kind: "列转置", path: `列转置 宽度=${w}` });
  }
  rows.sort((a, b) => b.score - a.score);
  return rows;
}

/* ---------------- 键盘位移 ---------------- */

const QWERTY = ["qwertyuiop", "asdfghjkl", "zxcvbnm"];

function keyboardNeighbor(ch, dx, dy) {
  for (let r = 0; r < QWERTY.length; r++) {
    const i = QWERTY[r].indexOf(ch);
    if (i < 0) continue;
    const nr = r + dy;
    if (nr < 0 || nr >= QWERTY.length) return ch;
    const row = QWERTY[nr];
    const ni = i + dx;
    if (ni < 0 || ni >= row.length) return ch;
    return row[ni];
  }
  return ch;
}

export function keyboardShiftSolve(t, crib = "") {
  const rows = [];
  const dirs = [[-1, 0, "左移一格"], [1, 0, "右移一格"], [0, -1, "上移一行"], [0, 1, "下移一行"]];
  for (const [dx, dy, label] of dirs) {
    const text = mapLetters(t, (c) => keyboardNeighbor(c, dx, dy));
    rows.push({ text, score: rankScore(text, crib), kind: "键盘", path: `QWERTY ${label}`, key: label });
  }
  rows.sort((a, b) => b.score - a.score);
  return rows;
}

/* ---------------- 汇总求解 ---------------- */

/**
 * 对一段密文跑全部古典求解器，返回按可信度降序的候选。
 * @param {string} t
 * @param {{crib?:string, limit?:number, kinds?:string[]}} opts
 */
export function solveClassical(t, opts = {}) {
  const crib = opts.crib || "";
  const limit = opts.limit || 16;
  const allow = opts.kinds ? new Set(opts.kinds) : null;
  const ok = (k) => !allow || allow.has(k);
  const pool = [];

  /* 第一梯队：全部是 O(26·n) 级别的轻量解法 */
  if (ok("凯撒")) pool.push(...caesarSolve(t, crib).slice(0, 3));
  if (ok("仿射")) pool.push(...affineSolve(t, crib).slice(0, 3));
  if (ok("Atbash")) {
    const x = atbash(t);
    pool.push({ text: x, score: rankScore(x, crib), kind: "Atbash", path: "Atbash 镜像", key: "atbash" });
  }
  if (ok("ROT47")) {
    const x = rot47(t);
    pool.push({ text: x, score: rankScore(x, crib), kind: "ROT47", path: "ROT47", key: "rot47" });
  }
  if (ok("维吉尼亚") && lettersOf(t).length >= 40) pool.push(...vigenereSolve(t, crib).slice(0, 3));
  if (ok("栅栏")) pool.push(...railFenceSolve(t, crib).slice(0, 3));
  if (ok("列转置")) pool.push(...columnarSolve(t, crib).slice(0, 2));
  if (ok("键盘")) pool.push(...keyboardShiftSolve(t, crib).slice(0, 2));

  /* 第二梯队：单表替换要跑退火，代价高。判定标准不用分数（高自由度解法会虚高），
     而用「完整词命中率」——真的解出明文时它一定不低。 */
  const solved = pool.some((r) => wordHitRate(r.text) >= 0.4);
  if (ok("单表替换") && lettersOf(t).length >= 40 && !solved) {
    const s = substitutionSolve(t, crib);
    pool.push({ text: s.text, score: s.score, kind: "单表替换", path: "单表替换（频率拟合 + 退火）", key: "simple-sub" });
  }

  const seen = new Set();
  const uniq = [];
  for (const r of pool.sort((a, b) => b.score - a.score)) {
    const k = r.text.slice(0, 200);
    if (seen.has(k)) continue;
    seen.add(k);
    uniq.push(r);
    if (uniq.length >= limit) break;
  }
  return uniq;
}

/* ---------------- 结构嗅探 ---------------- */

const isOneToken = (s) => /^\S+$/.test(s);

const SNIFF = [
  { id: "hex", name: "十六进制", op: "base16", score(t) {
      const s = t.trim().replace(/[\s,:;-]/g, "");
      if (s.length < 32 || s.length % 2 || !/^[0-9a-fA-F]+$/.test(s)) return 0;
      return /[0-9]/.test(s) ? 0.94 : 0.55;
    } },
  { id: "binary", name: "二进制串", op: "text-binary", score(t) {
      const s = t.trim();
      if (!/^[01\s]+$/.test(s)) return 0;
      return s.replace(/\s/g, "").length >= 32 ? 0.95 : 0;
    } },
  { id: "base64", name: "Base64", op: "base64", score(t) {
      const s = t.trim();
      if (!isOneToken(s) || s.length < 16) return 0;
      if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return 0;
      if (s.length % 4) return 0;
      const hasSym = /[+/]/.test(s), mixed = /[a-z]/.test(s) && /[A-Z]/.test(s), dig = /[0-9]/.test(s), pad = /=/.test(s);
      if (!(hasSym || pad || (mixed && dig))) return 0;   // 纯小写英文短语不算 base64
      return hasSym || pad ? 0.94 : 0.86;
    } },
  { id: "base32", name: "Base32", op: "base32", score(t) {
      const s = t.trim();
      if (!isOneToken(s) || s.length < 16 || /[a-z]/.test(s)) return 0;
      if (!/^[A-Z2-7]+={0,6}$/.test(s)) return 0;
      if (s.length % 8 && !/=/.test(s)) return 0;
      return /[2-7]/.test(s) ? 0.90 : 0.55;
    } },
  { id: "base58", name: "Base58", op: "base58", score(t) {
      const s = t.trim();
      if (!isOneToken(s) || s.length < 20) return 0;
      if (!/^[1-9A-HJ-NP-Za-km-z]+$/.test(s)) return 0;
      if (!/[0-9]/.test(s) || !/[A-Za-z]/.test(s)) return 0;   // 纯字母不算
      return /[A-HJ-NP-Z]/.test(s) ? 0.84 : 0.68;
    } },
  { id: "base85", name: "Base85", op: "base85", score(t) {
      const s = t.trim();
      if (!isOneToken(s) || s.length < 16 || !/^[!-u]+$/.test(s)) return 0;
      return /[!#$%&()*+,;<>?@^_`{|}~\-]/.test(s) ? 0.82 : 0;
    } },
  { id: "morse", name: "摩斯电码", op: "morse", score(t) {
      const s = t.trim();
      if (!/^[.\-−·_\s/|]{10,}$/.test(s)) return 0;
      return /[.\-−]/.test(s) ? 0.93 : 0;
    } },
  { id: "bacon", name: "培根密码", op: "bacon", score(t) {
      const s = t.replace(/\s/g, "");
      return s.length >= 20 && /^[ABab]+$/.test(s) ? 0.90 : 0;
    } },
  { id: "dna", name: "DNA 编码", op: "dna", score(t) {
      const s = t.replace(/\s/g, "");
      return s.length >= 20 && /^[ACGTacgt]+$/.test(s) ? 0.86 : 0;
    } },
  { id: "url", name: "URL 编码", op: "url", score(t) {
      const n = (t.match(/%[0-9a-fA-F]{2}/g) || []).length;
      return n >= 3 ? Math.min(0.95, 0.55 + n / 30) : 0;
    } },
  { id: "html", name: "HTML 实体", op: "html-entity", score(t) {
      const n = (t.match(/&(#x?[0-9a-fA-F]+|[a-zA-Z]{2,8});/g) || []).length;
      return n >= 2 ? Math.min(0.94, 0.6 + n / 30) : 0;
    } },
  { id: "unicode-esc", name: "Unicode 转义", op: "unicode-escape", score(t) {
      const n = (t.match(/\\u[0-9a-fA-F]{4}/g) || []).length;
      return n >= 2 ? Math.min(0.94, 0.62 + n / 25) : 0;
    } },
  { id: "qp", name: "Quoted-Printable", op: "quoted-printable", score(t) {
      const n = (t.match(/=[0-9A-F]{2}/g) || []).length;
      return n >= 3 && /=\r?\n/.test(t) ? 0.80 : 0;
    } },
  { id: "uu", name: "uuencode", op: "uuencode", score(t) { return /^begin [0-7]{3} \S+/m.test(t) ? 0.97 : 0; } },
  { id: "xx", name: "xxencode", op: "xxencode", score(t) { return /^begin [0-9]{3} \S+/m.test(t) && /[+\-]/.test(t) ? 0.72 : 0; } },
  { id: "jsfuck", name: "JSFuck", op: "jail-cheatsheet", score(t) {
      const s = t.replace(/\s/g, "");
      return s.length >= 40 && /^[\[\]()!+]+$/.test(s) ? 0.93 : 0;
    } },
  { id: "brainfuck", name: "Brainfuck", op: "brainfuck", score(t) {
      const s = t.trim();
      return s.length >= 20 && /^[+\-<>.,\[\]\s]+$/.test(s) && /[+\-<>]/.test(s) ? 0.91 : 0;
    } },
  { id: "zero-width", name: "零宽字符", op: "zero-width", score(t) {
      const n = [...t].filter((c) => "\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\ufeff\u180e\u061c".includes(c)).length;
      return n > 8 ? Math.min(0.99, 0.6 + n / 100) : 0;
    } },
  { id: "whitespace", name: "空白隐写", op: "whitespace-stego", score(t) {
      const n = (t.match(/[ \t]+$/gm) || []).length;
      return n > 6 ? Math.min(0.85, 0.4 + n / 40) : 0;
    } },
  { id: "cn-code", name: "中文电码", op: "cn-morse-code", score(t) {
      const s = t.trim();
      if (!/^(?:\d{4}[\s,]+)+\d{4}$/.test(s)) return 0;
      return 0.85;
    } },
  { id: "a1z26", name: "A1Z26", op: "a1z26", score(t) {
      const s = t.trim();
      if (!/^(?:\d{1,2}[\s,\-]+)+\d{1,2}$/.test(s)) return 0;
      const nums = s.split(/[\s,\-]+/).map(Number);
      if (nums.some((n) => !(n >= 1 && n <= 26))) return 0;
      return 0.82;
    } },
  { id: "base100", name: "Base100", op: "base100", score(t) {
      const a = [...t];
      if (a.length < 6) return 0;
      const n = a.filter((c) => { const p = c.codePointAt(0); return p >= 0x1f300 && p <= 0x1faff; }).length;
      return n / a.length > 0.7 ? 0.82 : 0;
    } },
];

/** 判断密文最可能的编码形态，返回 [{id,name,score,op}] 按分数降序 */
export function sniff(t) {
  const s = String(t).trim();
  if (!s) return [];
  /* 已经是可读明文时不报编码，否则普通英文句子会被误判成 Base32 */
  if (englishScore(s) > 0.45 && !/[\u200b-\u200d\ufeff\u2060]|\\u[0-9a-fA-F]{4}|%[0-9a-fA-F]{2}/.test(s)) return [];
  const rows = [];
  for (const r of SNIFF) {
    let v = 0;
    try { v = r.score(s); } catch { v = 0; }
    if (v > 0.3) rows.push({ id: r.id, name: r.name, score: v, op: r.op });
  }
  return rows.sort((a, b) => b.score - a.score);
}

/** 题型推断：给出用于展示的推理说明 */
export function infer(t) {
  const s = String(t).trim();
  const hints = sniff(s);
  const n = s.length;
  const ls = lettersOf(s).length;
  const digits = (s.match(/[0-9]/g) || []).length;
  const sym = n ? (n - ls - digits - (s.match(/\s/g) || []).length) / n : 0;
  const out = [];
  if (hints.length) out.push(`结构上最像 ${hints[0].name}（置信 ${(hints[0].score * 100).toFixed(0)}%），可先用「${hints[0].op}」直接解。`);
  if (ls > n * 0.6 && n >= 24) out.push(`字母占比 ${(ls / n * 100).toFixed(0)}%，属于字母类密文，优先跑古典求解（凯撒/仿射/维吉尼亚/单表替换）。`);
  if (digits > n * 0.6) out.push(`数字占比 ${(digits / n * 100).toFixed(0)}%，优先考虑 十进制/十六进制/ASCII 分组、A1Z26、中文电码。`);
  if (sym > 0.35 && !hints.length) out.push(`符号占比 ${(sym * 100).toFixed(0)}%，可能是替换表、键盘坐标或自定义映射。`);
  if (/\s/.test(s) && s.split(/\s+/).length > 8 && ls > n * 0.5) out.push(`存在 ${s.split(/\s+/).length} 个词块，强提示栅栏 / 转置 / 列置换。`);
  if (!out.length) out.push("没有明显结构特征，建议按「编码嗅探 → 古典求解 → 频率分析」顺序手动推进。");
  return out;
}
