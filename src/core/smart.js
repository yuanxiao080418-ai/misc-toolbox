/*
 * smart.js — 一键求解：结构嗅探 → 古典密码求解 → 编码链递归解码，合并排序。
 * 策略：先用 solver 的 sniff/infer 判断题型，再并行跑两条线：
 *   ① solveClassical —— 无密钥求凯撒/仿射/维吉尼亚/栅栏/单表替换等；
 *   ② smartDecode —— 对所有文本解码器做置信度打分并逐层展开（默认 3 层）。
 * 两条线统一用 solver.rankScore（词表命中为主）排序，避免高自由度解法虚高。
 */
import { strBytes, bytesStr, looksLikeText, printableRatio } from "./util.js";
import { allOps, getOp } from "./registry.js";
import { mergeParams } from "./run.js";
import { rankScore, sniff, infer, solveClassical, extractFlags, wordHitRate } from "./solver.js";

/* 参数需要额外猜测的操作：这里给出几组候选参数 */
const PARAM_VARIANTS = {
  "rail-fence": [{ rails: 2 }, { rails: 3 }, { rails: 4 }, { rails: 5 }],
  morse: [{ dot: ".", dash: "-" }, { dot: "\u00b7", dash: "-" }],
  "tap-code": [{ style: "digit" }, { style: "dots" }],
  "keyboard-coord": [{ mode: "t9" }, { mode: "t9seq" }, { mode: "qwerty" }],
  dna: [{ map: "acgt" }, { map: "atcg" }, { map: "comp" }],
  base64: [{ variant: "std" }, { variant: "url" }],
  "zero-width": [{ mode: "auto", charset: "auto", info: false }, { mode: "text", charset: "k330", info: false }, { mode: "binary", charset: "k330", info: false }],
  "whitespace-stego": [{ mode: "trail" }, { mode: "blank" }, { mode: "tabspace" }],
};

const SKIP = new Set(["base64-case-brute", "base64-stego", "barcode-decode", "wordlist-gen"]);

function readability(s) {
  if (!s || !s.length) return 0;
  let good = 0, bad = 0, cjk = 0, ascii = 0, ctrl = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (c === 9 || c === 10 || c === 13 || c === 32) { good++; continue; }
    if (c >= 0x20 && c < 0x7f) { good++; ascii++; continue; }
    if (c >= 0x4e00 && c <= 0x9fff) { good++; cjk++; continue; }
    if (c >= 0xa0 && c <= 0x2fff) { good += 0.6; continue; }
    if (c === 0xfffd || c < 0x20 || (c >= 0x7f && c < 0xa0)) { ctrl++; continue; }
    bad++;
  }
  const total = good + bad + ctrl;
  const r = good / total;
  const mix = Math.min(1, (ascii + cjk * 2) / total);
  return r * 0.75 + mix * 0.25 - Math.min(0.3, ctrl / total * 2);
}

function keyOf(s) { return String(s).replace(/[\s\u200b-\u200d\ufeff]/g, "").slice(0, 600); }

export function textDecoders() {
  return allOps().filter((op) =>
    op.kind === "text" && typeof op.decode === "function" && !SKIP.has(op.id) &&
    op.cat !== "sandbox" && op.cat !== "tools" && op.cat !== "kb"
  );
}

function candidatesFor(op) {
  const variants = PARAM_VARIANTS[op.id];
  if (!variants) return [mergeParams(op, {})];
  return variants.map((v) => mergeParams(op, v));
}

/**
 * @returns {Promise<Array<{text,path,score,depth}>>}
 */
export async function smartDecode(input, opts = {}) {
  const depth = Math.max(1, Math.min(4, opts.depth || 2));
  const crib = opts.crib || "";
  const beam = opts.beam || 8;
  const results = [];
  const seen = new Set([keyOf(input)]);
  const decoders = textDecoders();

  let frontier = [{ text: input, path: [], score: 0 }];
  for (let d = 1; d <= depth; d++) {
    const next = [];
    for (const node of frontier) {
      for (const op of decoders) {
        for (const params of candidatesFor(op)) {
          let out;
          try {
            out = await op.decode(node.text, params);
            if (out && typeof out === "object" && out.text !== undefined) out = out.text;
          } catch { continue; }
          if (typeof out !== "string" || !out.length || out.length > node.text.length * 12 + 4096) continue;
          const k = keyOf(out);
          if (seen.has(k)) continue;
          /* 统一用 solver 的语言模型打分：词表命中为主，符号乱码会被闸门压下去 */
          const score = rankScore(out, crib);
          if (score < 0.16) continue;
          seen.add(k);
          const rec = { text: out, path: [...node.path, op.name], score, depth: d, opId: op.id };
          results.push(rec);
          next.push(rec);
        }
      }
    }
    next.sort((a, b) => b.score - a.score);
    frontier = next.slice(0, beam).map((x) => ({ text: x.text, path: x.path, score: x.score }));
    if (!frontier.length) break;
  }
  results.sort((a, b) => b.score - a.score);
  return results.slice(0, opts.maxResults || 24);
}

function safeDetect(op, t) {
  try {
    const v = op.detect(t);
    return typeof v === "number" ? v : 0.2;
  } catch { return 0.2; }
}

/** 若首层被高置信识别为某种编码，就用对应操作脱掉这层壳；脱不掉返回 null */
function stripEncodeLayer(text) {
  const hints = sniff(text);
  if (!hints.length || hints[0].score < 0.75) return null;
  const op = getOp(hints[0].op);
  if (!op || typeof op.decode !== "function") return null;
  try {
    let out = op.decode(text, mergeParams(op, {}));
    if (out && typeof out === "object" && out.text !== undefined) out = out.text;
    if (typeof out !== "string" || !out.length || out === text) return null;
    return { name: op.name, text: out };
  } catch { return null; }
}

/**
 * 一键求解：脱壳 → 嗅探题型 → 古典密码求解 → 编码链递归解码，统一排序并收集 flag。
 * 先脱壳是为了处理 base64(凯撒(x)) 这类「外层编码 + 内层古典」的常见组合，
 * 否则古典求解器只能对着 base64 密文空转。
 * @returns {Promise<{hints:Array,reasons:Array<string>,flags:Array<string>,peel:Array<string>,results:Array,best:object|null,stats:object}>}
 */
export async function autoSolve(input, opts = {}) {
  const crib = opts.crib || "";
  const depth = Math.max(1, Math.min(4, opts.depth || 3));
  const limit = opts.limit || 24;

  const hints = sniff(input);
  const reasons = infer(input);
  const flags = new Set(extractFlags(input));

  /* 逐层脱壳，最多 3 层 */
  const peelPath = [];
  let cur = input;
  for (let i = 0; i < 3; i++) {
    const nx = stripEncodeLayer(cur);
    if (!nx) break;
    peelPath.push(nx.name);
    cur = nx.text;
  }

  const results = [];
  if (peelPath.length) {
    /* 摩斯 / 培根 / A1Z26 / 中文电码 / DNA 是一对一确定性映射，解出来就是结果，
       不该因为「不像英文散文」而被语言模型判 0 分。 */
    const DETERMINISTIC = new Set(["morse", "bacon", "a1z26", "cn-code", "dna"]);
    let sc = rankScore(cur, crib);
    if (DETERMINISTIC.has(hints[0] && hints[0].id)) sc = Math.max(sc, 0.5);
    results.push({ text: cur, path: [...peelPath], score: sc, depth: peelPath.length, src: "编码解码", kind: null });
  }

  /* 线路一：对脱壳后的文本做古典密码无密钥求解 */
  try {
    for (const r of solveClassical(cur, { crib, limit: 10 })) {
      results.push({ text: r.text, path: [...peelPath, r.path], score: r.score, depth: peelPath.length + 1, src: "古典求解", kind: r.kind });
    }
  } catch { /* 单条线路失败不影响整体 */ }

  /* 线路二：从脱壳后的文本继续递归展开编码链 */
  try {
    const rest = Math.max(1, depth - peelPath.length);
    for (const r of await smartDecode(cur, { depth: rest, crib, beam: 8, maxResults: 30 })) {
      results.push({ text: r.text, path: [...peelPath, ...r.path], score: r.score, depth: peelPath.length + r.depth, src: "编码链", kind: null });
    }
  } catch { /* 同上 */ }

  const all = results.sort((a, b) => b.score - a.score);
  const seen = new Set();
  const uniq = [];
  for (const r of all) {
    const k = r.text.replace(/\s+/g, "").slice(0, 180);
    if (seen.has(k)) continue;
    seen.add(k);
    uniq.push(r);
    if (uniq.length >= limit) break;
  }

  /* 只采用「第一个含 flag 的高分候选」的 flag。并列收集会让每个伪解都贡献一条
     形如 xxx{yyy} 的假 flag（本机实测 30 条候选能凑出 30 个假 flag）。 */
  for (const r of uniq) {
    if (r.score < 0.4) break;
    const found = extractFlags(r.text);
    if (found.length) { found.forEach((f) => flags.add(f)); break; }
  }

  return {
    hints,
    reasons,
    peel: peelPath,
    flags: [...flags],
    results: uniq,
    best: uniq[0] || null,
    stats: { total: results.length, peeled: peelPath.length },
  };
}

/* 文件首页提示：按魔数推荐操作 */export function fileHints(bytes) {
  const head = [...bytes.subarray(0, 8)].map((b) => b.toString(16).padStart(2, "0")).join("");
  const hints = [];
  const add = (t, ids) => hints.push({ t, ids });
  const headTxt = (() => { try { return new TextDecoder("utf-8", { fatal: false }).decode(bytes.subarray(0, Math.min(4096, bytes.length))); } catch { return ""; } })();
  if (head.startsWith("89504e47")) add("PNG 图像：先查块与尾部，再看 LSB/位平面", ["png-chunks", "lsb-extract", "bit-plane", "apng-frames"]);
  else if (head.startsWith("ffd8ff")) add("JPEG 图像：先看 EXIF 与尾部数据，再试 steghide", ["jpeg-info", "steghide", "carve"]);
  else if (head.startsWith("47494638")) add("GIF 图像：逐帧导出找差异帧", ["gif-frames", "gif-meta"]);
  else if (head.startsWith("504b0304")) add("ZIP/Office：看结构、伪加密、嵌套套娃，必要时字典爆破", ["zip-structure", "zip-fake-encrypt-fix", "zip-nest", "zip-matryoshka", "office-unpack", "zip-crack"]);
  else if (head.startsWith("25504446")) add("PDF：解析对象与流，扫内嵌图片", ["pdf-structure", "carve"]);
  else if (head.startsWith("cafebabe") || head.startsWith("7f454c46") || head.startsWith("4d5a")) add("可执行文件：看头与高熵节", ["pe-info", "elf-info", "strings"]);
  else if (head.startsWith("52494646")) add("RIFF（WAV/AVI）：看结构 + 频谱", ["wav-info", "spectrogram", "audio-lsb"]);
  else if (head.startsWith("d0cf11e0")) add("OLE 复合文档：抽 UTF-16 串 / office2john", ["ole-doc", "strings"]);
  else if (head.startsWith("1f8b08")) add("GZIP：先解压再识别", ["carve", "file-identify"]);
  else if (bytes.length >= 24 && bytes[0] === 0xd4 && bytes[1] === 0xc3 && bytes[2] === 0xb2 && bytes[3] === 0xa1) add("pcap 流量包：先看情报速览（网址/文件/工具/口令），再按协议深入", ["pcap-intel", "pcap-autopilot", "pcap-stats", "pcap-http", "pcap-usb"]);
  else if (bytes.length >= 24 && bytes[0] === 0x0a && bytes[1] === 0x0d && bytes[2] === 0x0d && bytes[3] === 0x0a) add("pcapng 流量包：先看情报速览（网址/文件/工具/口令），再按协议深入", ["pcap-intel", "pcap-autopilot", "pcap-stats", "pcap-http", "pcap-usb"]);
  if (!hints.length && (headTxt.match(/^(?:Received|From|Return-Path|Reply-To|To|Subject|Date|Message-ID|MIME-Version|Content-Type|Authentication-Results|X-[A-Za-z-]+):/gim) || []).length >= 3) add("邮件 .eml：先做钓鱼邮件研判，再做日志溯源", ["eml-analyze", "forensic-trace", "strings"]);
  else if (!hints.length && /MoveTo\s+-?\d+\s*,/.test(headTxt)) add("按键精灵鼠标录制脚本：直接还原点阵 PNG", ["mouse-script", "strings"]);
  if (!hints.length) add("未知类型：魔数 + 内嵌签名 + 熵图三连", ["file-identify", "carve", "entropy-scan", "strings"]);
  return hints;
}
