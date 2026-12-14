/*
 * analyze.js — 识别 / 分析 / 爆破：凯撒、ROT、Atbash、维吉尼亚、频率、零宽字符、空白隐写、熵。
 */
import { strBytes, bytesStr, shannonEntropy, hexOf, looksLikeText } from "./util.js";
import { register } from "./registry.js";
import { solveClassical, sniff, infer, extractFlags, wordHitRate } from "./solver.js";
import { decodeZeroWidth, encodeZeroWidth, formatZeroWidthReport, ZW_ALL, ZW_SETS } from "./zerowidth.js";

/* ---------------- 凯撒爆破 ---------------- */
const SHIFTS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

function shiftText(t, n, keepCase = true) {
  return [...t].map((ch) => {
    const c = ch.charCodeAt(0);
    const isUpper = c >= 65 && c <= 90, isLower = c >= 97 && c <= 122;
    if (!isUpper && !isLower) return ch;
    const base = isUpper ? 65 : 97;
    return String.fromCharCode(base + (((c - base + n) % 26) + 26) % 26);
  }).join("");
}

register({
  id: "caesar-brute",
  cat: "analyze",
  name: "凯撒 / ROT 爆破",
  desc: "26 个位移全部列出并给出英文可读性评分，附 ROT13、ROT47、ATBASH 一键结果。",
  tags: ["hot", "ctf"],
  params: [{ key: "shift", label: "指定位移（留空=全爆破）", type: "number", default: "" }],
  run(t, p) {
    const rows = [];
    if (p.shift !== "" && p.shift !== undefined) {
      rows.push(`位移 ${p.shift}: ${shiftText(t, Number(p.shift))}`);
    } else {
      for (let n = 0; n < 26; n++) if (n) rows.push(`[${String(n).padStart(2, "0")}] ${shiftText(t, n)}`);
    }
    const score = (s) => {
      const low = s.toLowerCase();
      const freq = ["the", "and", "flag", "ctf", "is", "of", "to", "in", "you", "that"];
      return freq.reduce((a, w) => a + (low.includes(w) ? 1 : 0), 0) + (low.match(/[a-z]/g) || []).length / 100;
    };
    rows.sort((a, b) => score(b.slice(5)) - score(a.slice(5)));
    const rot47 = [...t].map((ch) => {
      const c = ch.charCodeAt(0);
      return c >= 33 && c <= 126 ? String.fromCharCode(33 + ((c - 33 + 47) % 94)) : ch;
    }).join("");
    const atbash = [...t].map((ch) => {
      const c = ch.charCodeAt(0);
      if (c >= 65 && c <= 90) return String.fromCharCode(90 - (c - 65));
      if (c >= 97 && c <= 122) return String.fromCharCode(122 - (c - 97));
      return ch;
    }).join("");
    return rows.join("\n") + `\n\nROT13  ${shiftText(t, 13)}\nROT47  ${rot47}\nATBASH ${atbash}`;
  },
});

function atbash(t) {
  return [...t].map((ch) => {
    const c = ch.charCodeAt(0);
    if (c >= 65 && c <= 90) return String.fromCharCode(90 - (c - 65));
    if (c >= 97 && c <= 122) return String.fromCharCode(122 - (c - 97));
    return ch;
  }).join("");
}

register({
  id: "atbash",
  cat: "analyze",
  name: "Atbash / 反转字母表",
  desc: "A↔Z 镜像替换，自反（再算一次即还原）。",
  encode: (t) => atbash(t),
  decode: (t) => atbash(t),
});

/* ---------------- 维吉尼亚 ---------------- */
register({
  id: "vigenere",
  cat: "analyze",
  name: "维吉尼亚 / 自动密钥",
  desc: "给定密钥的标准维吉尼亚加解密；密钥大小写不敏感、非字母跳过且不消耗密钥位。",
  tags: ["ctf"],
  params: [{ key: "key", label: "密钥", type: "text", default: "KEY" }],
  encode(t, p) {
    const key = String(p.key || "").toUpperCase().replace(/[^A-Z]/g, "");
    if (!key) throw new Error("需要密钥");
    let ki = 0, out = "";
    for (const ch of t) {
      const c = ch.charCodeAt(0);
      const up = c >= 65 && c <= 90, lo = c >= 97 && c <= 122;
      if (!up && !lo) { out += ch; continue; }
      const base = up ? 65 : 97;
      out += String.fromCharCode(base + ((c - base + key.charCodeAt(ki % key.length) - 65) % 26));
      ki++;
    }
    return out;
  },
  decode(t, p) {
    const key = String(p.key || "").toUpperCase().replace(/[^A-Z]/g, "");
    if (!key) throw new Error("需要密钥");
    let ki = 0, out = "";
    for (const ch of t) {
      const c = ch.charCodeAt(0);
      const up = c >= 65 && c <= 90, lo = c >= 97 && c <= 122;
      if (!up && !lo) { out += ch; continue; }
      const base = up ? 65 : 97;
      out += String.fromCharCode(base + ((c - base - (key.charCodeAt(ki % key.length) - 65) + 26) % 26));
      ki++;
    }
    return out;
  },
});

/* ---------------- 频率分析 ---------------- */
register({
  id: "freq-analysis",
  cat: "analyze",
  name: "字频 / 熵分析",
  desc: "字符频次、重合指数（IC）、香农熵；用于判断单表替换、乱码或压缩数据。",
  run(t) {
    const s = t.replace(/\s/g, "");
    const freq = new Map();
    for (const ch of s) freq.set(ch, (freq.get(ch) || 0) + 1);
    const sorted = [...freq.entries()].sort((a, b) => b[1] - a[1]);
    const total = s.length || 1;
    const letters = [...s.toUpperCase()].filter((c) => c >= "A" && c <= "Z");
    const counts = new Array(26).fill(0);
    letters.forEach((c) => counts[c.charCodeAt(0) - 65]++);
    const n = letters.length;
    const ic = n > 1 ? counts.reduce((a, c) => a + c * (c - 1), 0) / (n * (n - 1)) : 0;
    const ent = shannonEntropy(strBytes(t));
    const top = sorted.slice(0, 18).map(([c, v]) => `${c === " " ? "␠" : c}:${v}(${(v / total * 100).toFixed(1)}%)`).join("  ");
    const hist = counts.map((c, i) => `${String.fromCharCode(65 + i)} ${"█".repeat(Math.round(c / Math.max(...counts, 1) * 24))} ${c}`).join("\n");
    return [
      `字符数 ${s.length}（去空白），不同字符 ${freq.size}`,
      `香农熵 ${ent.toFixed(3)} bit/byte  ${ent > 6.5 ? "→ 接近随机（加密/压缩/已编码）" : ent < 4 ? "→ 自然语言或重复模式" : "→ 混合"}`,
      `字母数 ${n}，重合指数 IC = ${ic.toFixed(4)}  ${n > 20 ? (Math.abs(ic - 0.066) < 0.008 ? "→ 单表替换/自然语言" : Math.abs(ic - 0.038) < 0.006 ? "→ 多表替换（维吉尼亚）" : "") : "（样本太小，仅供参考）"}`,
      "",
      `高频字符：${top}`,
      "",
      "字母直方图：",
      hist,
    ].join("\n");
  },
});

/* ---------------- 零宽字符 ---------------- */
/*
 * 算法与参数见 core/zerowidth.js。
 * 这里只负责把它接进界面：解码方向做「字符集 × 宽度 × 模式」的自动打分，
 * 编码方向按 330k 的原格式重新生成零宽串（可混入载体文本）。
 */
register({
  id: "zero-width",
  cat: "analyze",
  name: "零宽字符隐写",
  desc: "提取文本里隐藏的零宽字符。兼容 330k / Kei Misawa 的 unicode_steganography（4 进制 · ZWNJ/ZWJ/PDF/BOM），并自动探测字符集与文本 / 二进制两种模式。",
  tags: ["stego", "hot"],
  defaultDir: "decode",
  params: [
    { key: "mode", label: "模式", type: "select", default: "auto", options: [
      { value: "auto", label: "自动（文本 + 二进制都试）" },
      { value: "text", label: "文本模式：8 位 / UTF-16 码元（330k 默认）" },
      { value: "binary", label: "二进制模式：4 位 / 字节" },
    ] },
    { key: "charset", label: "字符集", type: "select", default: "auto", options: [
      { value: "auto", label: "自动探测" },
      { value: "order", label: "按出现顺序前 N 种" },
      { value: "k330", label: "330k 默认：ZWNJ ZWJ PDF BOM" },
      { value: "zwsp4", label: "ZWSP ZWNJ ZWJ WJ" },
      { value: "zws4", label: "ZWSP ZWNJ ZWJ BOM" },
      { value: "b2zwsp", label: "2 字符：ZWSP=0 ZWNJ=1" },
      { value: "b2nd", label: "2 字符：ZWNJ=0 ZWJ=1" },
    ] },
    { key: "out", label: "输出格式", type: "select", default: "auto", options: [
      { value: "auto", label: "自动（可读则文本，否则十六进制）" },
      { value: "text", label: "文本" },
      { value: "hex", label: "十六进制" },
      { value: "base64", label: "Base64" },
    ] },
    { key: "info", label: "附上识别信息（字符集 / 模式 / 得分）", type: "bool", default: true },
    { key: "keep", label: "附上剔除零宽后的正文", type: "bool", default: false },
    { key: "carrier", label: "载体文本（仅编码方向：留空则输出纯零宽串）", type: "textarea", default: "" },
  ],
  decode(t, p) {
    const r = decodeZeroWidth(t, { charset: p.charset, mode: p.mode });
    return formatZeroWidthReport(r, { info: p.info !== false, out: p.out, keep: !!p.keep });
  },
  encode(t, p) {
    if (!t) return "请输入要隐藏的内容。";
    const charset = p.charset && p.charset !== "auto" && p.charset !== "order" ? p.charset : "k330";
    const mode = p.mode === "binary" ? "binary" : "text";
    const zw = encodeZeroWidth(t, { charset, mode, carrier: p.carrier || "" });
    const n = [...zw].filter((c) => ZW_ALL.has(c)).length;
    const set = ZW_SETS.find((s) => s.key === charset) || ZW_SETS[0];
    const tail = [
      "",
      `—— 已生成 ${n} 个零宽字符（${set.chars.length} 进制 · ${mode === "text" ? "文本模式 8 位/码元" : "二进制模式 4 位/字节"} · ${set.name}）`,
      p.carrier ? "—— 上方含载体文本，可直接复制整段" : "—— 纯零宽串肉眼不可见，全选复制即可；填「载体文本」可生成可见版本",
    ].join("\n");
    return zw + tail;
  },
  detect(t) {
    let n = 0;
    for (const c of t) if (ZW_ALL.has(c)) n++;
    if (!n) return 0;
    return Math.min(0.55 + n / 40, 0.97);
  },
});

/* ---------------- 空白隐写 ---------------- */
register({
  id: "whitespace-stego",
  cat: "analyze",
  name: "空白字符隐写",
  desc: "行尾空格/制表符、行间空行数量都能编码。这里把 空格/制表符 与 空行数 分别转比特。",
  tags: ["stego"],
  params: [{ key: "mode", label: "模式", type: "select", default: "trail", options: [
    { value: "trail", label: "行尾空格=0 / 制表符=1" },
    { value: "blank", label: "空行数编码（1 空行=0，2 空行=1）" },
    { value: "tabspace", label: "全文 空格/制表 序列" },
  ] }],
  run(t, p) {
    const lines = t.split(/\r?\n/);
    let bits = [];
    if (p.mode === "blank") {
      let run = 0;
      for (const l of lines) {
        if (!l.trim()) { run++; continue; }
        if (run > 0) { bits.push(run >= 2 ? 1 : 0); run = 0; }
      }
    } else if (p.mode === "tabspace") {
      bits = [...t].filter((c) => c === " " || c === "\t").map((c) => (c === "\t" ? 1 : 0));
    } else {
      for (const l of lines) {
        const m = l.match(/[ \t]+$/);
        if (!m) continue;
        for (const ch of m[0]) bits.push(ch === "\t" ? 1 : 0);
      }
    }
    if (!bits.length) return "未提取到空白比特（检查模式：行尾 / 空行 / 全文）";
    const bytes = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) {
      let v = 0; for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
      bytes.push(v);
    }
    const bin = Uint8Array.from(bytes);
    return `比特 ${bits.length}（${bits.join("").slice(0, 120)}${bits.length > 120 ? "…" : ""}）\n字节 ${bin.length}\n\n${looksLikeText(bytesStr(bin)) ? bytesStr(bin) : hexOf(bin, " ")}`;
  },
});

/* ---------------- 一键自动解题 ---------------- */
register({
  id: "auto-solve",
  cat: "analyze",
  name: "一键自动解题",
  desc: "无密钥求解：先嗅探编码形态，再跑凯撒 / 仿射 / Atbash / ROT47 / 维吉尼亚 / Beaufort / 栅栏 / 列转置 / 键盘位移 / 单表替换，按可信度排序并给出下一步建议。",
  tags: ["hot", "ctf"],
  params: [
    { key: "crib", label: "目标特征（可选，如 flag）", type: "text", default: "" },
    { key: "top", label: "显示候选数", type: "number", default: 8 },
  ],
  run(t, p) {
    const crib = String(p.crib || "").trim();
    const top = Math.max(1, Math.min(20, Number(p.top) || 8));
    const out = [];

    const hints = sniff(t);
    out.push("【题型嗅探】" + (hints.length
      ? hints.slice(0, 4).map((h) => `${h.name} ${(h.score * 100).toFixed(0)}%`).join("  /  ")
      : "无强编码特征，按古典密码处理"));
    out.push("【推理】" + infer(t).join("\n        "));

    const res = solveClassical(t, { crib, limit: top });
    out.push("", "【求解候选】（按可信度降序）");
    res.forEach((r, i) => {
      out.push(`${String(i + 1).padStart(2)}. [${r.score.toFixed(3)}] ${r.path}`);
      out.push("    " + r.text.slice(0, 300).replace(/\n/g, "\n    "));
    });

    const flags = extractFlags(res.map((r) => r.text).join("\n"));
    if (flags.length) out.push("", "【提取到的 flag】", ...flags.slice(0, 6).map((f) => "  " + f));

    const best = res[0];
    if (best) {
      const wh = wordHitRate(best.text);
      out.push("", "【结论】");
      if (wh >= 0.5) out.push(`很可能已解出明文（完整词命中 ${(wh * 100).toFixed(0)}%）：${best.path}`);
      else if (flags.length) out.push(`已提取到 flag，排名第一的候选为：${best.path}`);
      else if (best.score < 0.35) out.push(`未得到高可信结果（最高 ${best.score.toFixed(3)}）。可补充目标特征、加长样本，或改用「字频 / 熵分析」判断加密类型后再定点爆破。`);
      else out.push(`最高分 ${best.score.toFixed(3)}，可信度中等：${best.path}。建议人工核对前若干候选。`);
    }
    return out.join("\n");
  },
});
/* ---------------- 文本统计 / 差异 ---------------- */
register({
  id: "text-stats",
  cat: "analyze",
  name: "文本体检",
  desc: "长度、字节数、行数、可打印率、疑似语言、可疑特征（长 base64 段、URL、hex 段）一次列清。",
  run(t) {
    const bytes = strBytes(t);
    const lines = t.split(/\r?\n/);
    const words = t.trim().split(/\s+/).filter(Boolean);
    const b64 = t.match(/[A-Za-z0-9+/]{24,}={0,2}/g) || [];
    const hexs = t.match(/\b[0-9a-fA-F]{32,}\b/g) || [];
    const urls = t.match(/https?:\/\/[^\s"'<>]+/g) || [];
    const cjk = [...t].filter((c) => /[\u4e00-\u9fff]/.test(c)).length;
    return [
      `字符 ${t.length}　字节 ${bytes.length}　行 ${lines.length}　词 ${words.length}`,
      `中文占比 ${(cjk / Math.max(t.length, 1) * 100).toFixed(1)}%　可打印率 ${(bytes.filter((b) => b === 9 || b === 10 || (b >= 32 && b < 127)).length / Math.max(bytes.length, 1) * 100).toFixed(1)}%`,
      `熵 ${shannonEntropy(bytes).toFixed(3)} bit/byte`,
      "",
      b64.length ? `发现 ${b64.length} 段疑似 base64（最长 ${Math.max(...b64.map((s) => s.length))} 字符）` : "无长 base64 段",
      hexs.length ? `发现 ${hexs.length} 段长 hex` : "无长 hex 段",
      urls.length ? `URL ${urls.length} 条：\n  ` + urls.slice(0, 5).join("\n  ") : "无 URL",
    ].join("\n");
  },
});
