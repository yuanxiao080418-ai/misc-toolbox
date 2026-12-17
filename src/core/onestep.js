/*
 * onestep.js — 分方向「一键解题」（作者：圆肖）
 *
 * 设计目标：拿到一个文件，不知道该用哪 30 个操作里的哪几个时，
 *          按方向各给一个入口，一次跑完整条检测链，输出「按可信度排序的结论」，
 *          而不是把十几个操作的原始输出堆给用户。
 *
 * 三个关键设计：
 *   1. 链式复用：本模块不重写任何算法，全部通过 runOp() 调用已注册的操作，
 *      保证「一键」与「单点操作」结果永远一致，不会出现两套实现漂移。
 *   2. 条件步：每一步可声明 when(kind, ctx)，例如 ZIP 才有必要跑「中央目录重建」、
 *      检测到加密才跑「掩码爆破」、PNG 才跑「APNG 帧提取」，避免无效报告。
 *   3. 判决层：每步输出先过 digest() —— 抽 flag / 凭据 / 命中行，再按分值排序。
 *      用户先看结论，需要核对时再展开某一步的完整输出。
 */
import { getOp, register } from "./registry.js";
import { runOp } from "./run.js";
import { detectFile } from "./dropfile.js";
import { esc, fmtSize, bytesFromBase64, hexOf } from "./util.js";
import { detectBuddha } from "./buddha.js";

/* ================= 判决层 ================= */

/* flag 形态：flag{...} / ctf{...} / swpuctf{...} / nssctf{...} 等 */
const FLAG_RE = /(?:[A-Za-z0-9_]*ctf[A-Za-z0-9_]*|[A-Za-z0-9_]*flag[A-Za-z0-9_]*)\s*\{[^}\r\n]{1,160}\}/gi;
const CRED_RE = /(?:password|passwd|pwd|passphrase|口令|密码|secret|api[_-]?key|access[_-]?key|token)\s*[:=：]\s*\S{2,48}/gi;
/* 无状态副本：/g 的 test() 会改 lastIndex，逐行判断必须用不带 g 的版本 */
const FLAG_T = new RegExp(FLAG_RE.source, "i");
const CRED_T = new RegExp(CRED_RE.source, "i");
/* 「有货」的措辞。注意必须能区分「未发现 XX」这种否定句 */
const HIT_RE = /(★|命中|疑似|异常|隐藏|嵌入|隧道|爆破成功|解出|检出|发现|⚠|可疑|关键|明文|明文凭据|加密)/;
/* 否定 / 无信息行：以「未、无、没有、不存在、---、·」开头，或出现「未解出/未提取」等 */
const NEG_RE = /^(?:未|无|没有|不存在|0\s*个|未见|---|—|·|•|-)/;
const NEG_IN = /未(?:解出|提取|发现|检测|识别|命中|导出|匹配|发现)|没有(?:可|识别|提取)/;

function digest(text) {
  const s = String(text || "");
  const flags = [];
  for (const m of s.matchAll(FLAG_RE)) {
    const v = m[0].trim();
    if (!flags.includes(v)) flags.push(v);
    if (flags.length >= 6) break;
  }
  const creds = [];
  for (const m of s.matchAll(CRED_RE)) {
    const v = m[0].trim().slice(0, 80);
    if (!creds.includes(v)) creds.push(v);
    if (creds.length >= 5) break;
  }
  const hits = [];
  for (const raw of s.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || NEG_RE.test(line) || NEG_IN.test(line)) continue;
    if (!(HIT_RE.test(line) || FLAG_T.test(line) || CRED_T.test(line))) continue;
    // FLAG_RE / CRED_RE 带 g，matchAll 之外不要直接 test()（会改 lastIndex）
    if (line.length > 200) continue;
    hits.push(line);
    if (hits.length >= 6) break;
  }
  const score = flags.length ? 100 : creds.length ? 62 : hits.length ? 42 : 8;
  return { flags, creds, hits, score };
}

/* ================= 子类型识别 ================= */

const hexHead = (b, n = 12) =>
  Array.from(b.subarray(0, Math.min(n, b.length)))
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");

function subKind(bytes, name = "") {
  const h = hexHead(bytes, 12);
  const ext = (String(name).match(/\.([A-Za-z0-9]{1,8})$/) || [, ""])[1].toLowerCase();
  if (h.startsWith("89504e470d0a1a0a")) return "png";
  if (h.startsWith("ffd8ff")) return "jpeg";
  if (h.startsWith("47494638")) return "gif";
  if (h.startsWith("424d")) return "bmp";
  if (h.startsWith("52494646")) {
    const t = new TextDecoder("latin1").decode(bytes.subarray(8, 12));
    if (t === "WEBP") return "webp";
    if (t === "WAVE") return "wav";
    if (t === "AVI ") return "avi";
    return "riff";
  }
  if (h.startsWith("25504446")) return "pdf";
  if (h.startsWith("504b0304") || h.startsWith("504b0506") || h.startsWith("504b0708")) {
    if (/^(docx|xlsx|pptx|docm|xlsm|pptm|odt|ods|odp)$/.test(ext)) return "office";
    return "zip";
  }
  if (h.startsWith("526172211a07")) return "rar";
  if (h.startsWith("377abcaf271c")) return "7z";
  if (h.startsWith("1f8b")) return "gzip";
  if (h.startsWith("425a68")) return "bzip2";
  if (h.startsWith("fd377a585a00")) return "xz";
  if (h.startsWith("28b52ffd")) return "zstd";
  if (h.startsWith("4d534346")) return "cab";
  if (h.startsWith("d0cf11e0")) return "ole";
  if (h.startsWith("7b5c727466")) return "rtf";
  if (h.startsWith("4d5a")) return "pe";
  if (h.startsWith("7f454c46")) return "elf";
  if (h.startsWith("494433")) return "mp3";
  // 无 ID3 的裸 MP3：帧同步 0xFFE? + layer=01(III)
  if (bytes.length >= 2 && bytes[0] === 0xff && (bytes[1] & 0xe0) === 0xe0 && (bytes[1] & 0x06) === 0x02) return "mp3";
  if (h.startsWith("664c6143")) return "flac";
  if (h.startsWith("4f676753")) return "ogg";
  if (h.startsWith("fff1") || h.startsWith("fff9")) return "aac";
  if (h.startsWith("454c4646")) return "evtx";
  if (h.startsWith("1a45dfa3")) return "mkv";
  if (bytes.length >= 24) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, Math.min(bytes.byteLength, 24));
    const m = dv.getUint32(0, false);
    if (m === 0xa1b2c3d4 || m === 0xd4c3b2a1 || m === 0xa1b23c4d || m === 0x4d3cb2a1) return "pcap";
    if (m === 0x0a0d0d0a) return "pcapng";
  }
  if (h.startsWith("454c464c495445")) return "memdump";
  if (ext === "pcap" || ext === "pcapng" || ext === "cap") return "pcap";
  // 文本形态：邮件 .eml / 按键精灵鼠标录制脚本（只看开头 4KB）
  if (bytes.length >= 8) {
    let headTxt = "";
    try { headTxt = new TextDecoder("utf-8", { fatal: false }).decode(bytes.subarray(0, Math.min(4096, bytes.length))); } catch { headTxt = ""; }
    const hdrHits = (headTxt.match(/^(?:Received|From|Return-Path|Reply-To|To|Subject|Date|Message-ID|MIME-Version|Content-Type|Authentication-Results|Delivered-To|X-[A-Za-z-]+):/gim) || []).length;
    if (hdrHits >= 3) return "eml";
    if (/MoveTo\s+-?\d+\s*,/.test(headTxt)) return "mousescript";
  }
  return "unknown";
}

const isImage = (sub) => ["png", "jpeg", "gif", "bmp", "webp", "tiff"].includes(sub);
const isArchive = (sub) => ["zip", "rar", "7z", "gzip", "bzip2", "xz", "zstd", "cab"].includes(sub);
const isAudio = (sub) => ["wav", "mp3", "flac", "ogg", "aac", "mid", "riff"].includes(sub);
const isTraffic = (sub) => ["pcap", "pcapng"].includes(sub);

/* ================= 链执行器 ================= */

const STEP_TIMEOUT_MS = 15000;

async function runStep(step, bytes, ctx) {
  const op = getOp(step.op);
  const label = step.label || op?.name || step.op;
  if (!op) return { label, opId: step.op, state: "miss", ms: 0, text: `（操作 ${step.op} 未注册）`, files: [] };
  if (typeof op.runFile !== "function") {
    return { label, opId: op.id, state: "skip", ms: 0, text: "（该项不是文件操作，已跳过）", files: [] };
  }
  const t0 = performance.now();
  const limit = step.timeout || STEP_TIMEOUT_MS;
  try {
    // 单步超时：某一步卡住（大图逐像素、WASM 加载）不能拖死整条链
    let timer = null;
    const res = await Promise.race([
      runOp(op, "file", bytes, step.params || {}, ctx),
      new Promise((_, rej) => { timer = setTimeout(() => rej(new Error(`该步超过 ${(limit / 1000).toFixed(0)}s 未返回`)), limit); }),
    ]).finally(() => { if (timer) clearTimeout(timer); });
    return {
      label,
      opId: op.id,
      state: "ok",
      ms: res.ms || performance.now() - t0,
      text: res.text || "",
      files: res.files || [],
    };
  } catch (e) {
    const msg = String(e?.message || e);
    const timedOut = /未返回/.test(msg);
    return {
      label,
      opId: op.id,
      state: timedOut ? "timeout" : "fail",
      ms: performance.now() - t0,
      text: timedOut ? `（超时）${msg}\n可能原因：图片过大导致逐像素运算慢，或 WASM/Worker 未就绪。可单独打开该操作、缩小图片或调整参数再跑。` : `执行失败：${msg}`,
      files: [],
    };
  }
}

/**
 * 跑一条链，返回步骤结果数组（含 when 过滤与 heavy 体积保护）。
 * step.adopt = true 时，该步产出的第一个文件（如「伪加密修复」的 fixed.zip）会成为
 * 后续步骤的输入字节——否则修复完的 zip 没法接着解压，一键链等于白修。
 */
async function runChain(steps, bytes, ctx, sink) {
  const out = [];
  let cur = bytes;
  for (const step of steps) {
    if (step.maxBytes && cur.length > step.maxBytes) {
      out.push({ label: step.label || step.op, opId: step.op, state: "skip", ms: 0, text: `（文件 ${fmtSize(cur.length)} 超过该步上限 ${fmtSize(step.maxBytes)}，已跳过）`, files: [] });
      continue;
    }
    if (typeof step.when === "function") {
      let ok = false;
      try {
        ok = !!step.when({
          bytes: cur,
          size: cur.length,
          textOf: (id) => out.find((r) => r.opId === id)?.text || "",
          has: (id) => out.some((r) => r.opId === id && r.state === "ok"),
        });
      } catch { ok = false; }
      if (!ok) {
        out.push({ label: step.label || step.op, opId: step.op, state: "skip", ms: 0, text: "（条件不满足，已跳过）", files: [] });
        continue;
      }
    }
    if (sink) sink(step.label || step.op);
    const r = await runStep(step, cur, ctx);
    if (step.adopt && r.state === "ok" && r.files && r.files.length) {
      const nf = r.files[0];
      if (nf && nf.bytes && nf.bytes.length && nf.bytes !== cur) {
        cur = nf.bytes;
        r.adopted = nf.name || "fixed";
        r.text = `${r.text || ""}\n（已采用修复产物 ${r.adopted}（${fmtSize(cur.length)}）作为后续步骤的输入）`;
      }
    }
    out.push(r);
  }
  return out;
}

/* ================= 报告渲染 ================= */

function collectFiles(results) {
  const seen = new Set();
  const out = [];
  for (const r of results) {
    for (const f of r.files || []) {
      const key = `${f.name}|${(f.bytes?.length || 0)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(f);
      if (out.length >= 40) return out;
    }
  }
  return out;
}

function clip(s, n) {
  const t = String(s || "");
  return t.length > n ? t.slice(0, n) + `\n…（后 ${t.length - n} 字符已折叠，进入对应操作查看完整输出）` : t;
}

function shortSummary(text) {
  const d = digest(text);
  if (d.flags.length) return `★ ${d.flags[0]}`;
  if (d.creds.length) return `★ ${d.creds[0]}`;
  if (d.hits.length) return d.hits[0].slice(0, 110);
  const first = String(text || "").split(/\r?\n/).map((x) => x.trim()).filter(Boolean)[0] || "（无输出）";
  return first.slice(0, 110);
}

function reportHtml(def, meta, results) {
  const flags = [];
  const creds = [];
  const graded = results.map((r) => {
    const d = digest(r.text);
    for (const f of d.flags) if (!flags.includes(f)) flags.push(f);
    for (const c of d.creds) if (!creds.includes(c)) creds.push(c);
    return { ...r, d };
  });
  const ranked = graded
    .filter((r) => r.state === "ok" && r.d.score > 8)
    .sort((a, b) => b.d.score - a.d.score)
    .slice(0, 6);
  const totalMs = results.reduce((a, r) => a + (r.ms || 0), 0);
  const okN = results.filter((r) => r.state === "ok").length;

  const verdict = flags.length
    ? `<div class="os-flag">${flags.map((f) => `<code>${esc(f)}</code>`).join("")}</div>
       <div class="os-note">直接命中 flag 形态，优先核对这一步的完整输出确认上下文。</div>`
    : creds.length
      ? `<div class="os-flag">${creds.map((c) => `<code>${esc(c)}</code>`).join("")}</div>
         <div class="os-note">命中凭据 / 口令字段，下一步通常是拿它去解压缩包或登录。</div>`
      : ranked.length
        ? `<div class="os-note">未直接命中 flag，但有 <b>${ranked.length}</b> 步出现有效线索，按强弱排列如下。</div>`
        : `<div class="os-note">这一轮没有明显命中。建议：换方向入口（例如把文件丢进「万能一键」重新认类型），或按「套路手册」手工推进。</div>`;

  const nexts = ranked.slice(0, 4).map((r) => `<a class="os-next" href="#/op/${r.opId}">${esc(r.label)} <span class="mono">#/op/${r.opId}</span></a>`).join("");

  return `
  <div class="os-report">
    <div class="os-verdict">
      <div class="os-v-head">
        <span class="os-v-t">${esc(def.name)}</span>
        <span class="chip chip-primary">${esc(meta.label)}</span>
        <span class="chip">${esc(fmtSize(meta.size))}</span>
        <span class="chip">${okN}/${results.length} 步完成 · ${totalMs.toFixed(0)} ms</span>
      </div>
      ${verdict}
      ${nexts ? `<div class="os-nexts"><span class="os-next-t">核对与深挖：</span>${nexts}</div>` : ""}
    </div>
    <table class="os-table">
      <thead><tr><th>#</th><th>检测项</th><th>状态</th><th>摘要</th></tr></thead>
      <tbody>
      ${graded.map((r, i) => `<tr class="${r.d.score >= 100 ? "is-flag" : r.d.score >= 60 ? "is-hot" : ""}">
        <td class="mono">${i + 1}</td>
        <td>${esc(r.label)}</td>
        <td><span class="os-state os-${r.state}">${r.state === "ok" ? "完成" : r.state === "skip" ? "跳过" : r.state === "timeout" ? "超时" : "失败"}</span>
          <span class="os-ms mono">${r.ms ? r.ms.toFixed(0) + "ms" : ""}</span></td>
        <td class="os-sum">${esc(shortSummary(r.text))}</td>
      </tr>`).join("")}
      </tbody>
    </table>
    ${graded.filter((r) => r.state !== "skip" && r.text.trim()).map((r, i) => `
      <details class="os-detail"${i === 0 ? " open" : ""}>
        <summary>${esc(r.label)} · 完整输出<span class="os-ms mono">${(r.text || "").length} 字符</span></summary>
        <pre class="os-pre">${esc(clip(r.text, 4000))}</pre>
      </details>`).join("")}
  </div>`;
}

function reportText(def, meta, results) {
  const graded = results.map((r) => ({ ...r, d: digest(r.text) }));
  const flags = [...new Set(graded.flatMap((r) => r.d.flags))];
  const creds = [...new Set(graded.flatMap((r) => r.d.creds))];
  const totalMs = results.reduce((a, r) => a + (r.ms || 0), 0);
  const lines = [
    `${def.name}　${meta.name || ""}　${meta.label}　${fmtSize(meta.size)}`,
    `${results.length} 步 · 完成 ${results.filter((r) => r.state === "ok").length} · 用时 ${totalMs.toFixed(0)} ms`,
    "────────────────────────────",
    ...graded.map((r, i) => {
      const mark = r.d.score >= 100 ? "★flag" : r.d.score >= 60 ? "★凭据" : r.d.score > 8 ? "·线索" : " ";
      const st = r.state === "ok" ? "ok  " : r.state === "skip" ? "skip" : r.state === "timeout" ? "TMO " : "FAIL";
      return `[${String(i + 1).padStart(2)}] ${mark.padEnd(6)} ${st} ${r.label.padEnd(16)} ${shortSummary(r.text)}`;
    }),
    "────────────────────────────",
    flags.length ? "命中 flag：\n" + flags.map((f) => "  " + f).join("\n")
      : creds.length ? "命中凭据：\n" + creds.map((c) => "  " + c).join("\n")
        : "未命中 flag / 凭据。看上面标 ★线索 的行，或点进对应操作深挖。",
    "",
    "核对入口：每条状态为「完成」的检测项都对应一个独立操作，可直接在页面打开看完整输出。",
  ];
  return lines.join("\n");
}

/* ================= 分方向链定义 ================= */

const DIRS = {};

DIRS["one-image"] = {
  name: "图片一键解题",
  icon: "image",
  desc: "PNG/JPEG/BMP/WebP：结构 → LSB 第 0/1 位 → 位平面 → 通道运算 → 二维码 → steghide → 字符串 → 尾部雕刻",
  accept: "图片文件",
  steps: ({ sub }) => [
    ...(sub === "png"
      ? [{ op: "png-chunks", label: "PNG 块结构" }]
      : sub === "jpeg"
        ? [{ op: "jpeg-info", label: "JPEG 结构 / EXIF" }]
        : [{ op: "file-identify", label: "格式识别" }]),
    { op: "lsb-extract", label: "LSB 第 0 位", params: { channels: "rgb", bit: 0 } },
    { op: "lsb-extract", label: "LSB 第 1 位", params: { channels: "rgb", bit: 1 } },
    { op: "bit-plane", label: "位平面 R0", params: { ch: "r", bit: 0, scale: 1 } },
    { op: "stegsolve-channels", label: "通道 R-G", params: { expr: "r-g" } },
    { op: "stegsolve-channels", label: "通道 R^G", params: { expr: "r^g" } },
    { op: "stegsolve-channels", label: "通道 G-B", params: { expr: "g-b" } },
    { op: "barcode-decode", label: "二维码 / 条码", params: { harder: true, invert: true } },
    { op: "steghide", label: "steghide 提取", params: { key: "", max: 8 }, maxBytes: 32 * 1024 * 1024 },
    { op: "strings", label: "可打印串", params: { min: 6, utf16: true, kw: "flag|ctf|key|pass|secret", limit: 200 } },
    { op: "carve", label: "尾部雕刻", params: { minSize: 256 } },
  ],
};

DIRS["one-archive"] = {
  name: "压缩包一键解题",
  icon: "package",
  desc: "ZIP 结构/伪加密 → 伪加密修复 → 中央目录重建 → 条目解压 → 识别到真加密自动爆破（ZipCrypto 字典+6 位/4 位数字；AES/RAR/7z 走内置 7-Zip 字典+数字掩码）→ 内建 7-Zip 清单/解包 → 嵌套/套娃递归解压 → 同质文件分析 / 批量二维码 / 图片时间戳 → 裸流解压 → 尾部雕刻",
  accept: "zip / rar / 7z / gzip",
  steps: ({ sub }) => [
    ...(sub === "zip"
      ? [
          { op: "zip-structure", label: "ZIP 结构 / 伪加密" },
          {
            op: "zip-fake-encrypt-fix",
            label: "伪加密修复（带校验，修好的包接续后续步骤）",
            adopt: true,
            when: (c) => /检测到 \d+ 个伪加密/.test(c.textOf("zip-structure")),
          },
          { op: "zip-cd-rebuild", label: "中央目录重建" },
          { op: "zip-extract", label: "条目解压", params: { preview: 1500 } },
          // —— 识别到真加密（ZipCrypto）：不等人点，自动按 字典 → 6 位数字 → 4 位数字 爆破，命中即用明文接续 ——
          {
            op: "zip-crack",
            label: "识别到 ZIP 加密 → ZipCrypto 字典自动爆破",
            params: { max: 800 },
            adopt: true,
            when: (c) => /真加密条目 \d+ 个/.test(c.textOf("zip-structure")),
          },
          {
            op: "zipcrypto-mask",
            label: "ZipCrypto 6 位数字自动爆破（000000-999999）",
            params: { charset: "digits", len: 6, max: 1000000 },
            adopt: true,
            when: (c) => /真加密条目 \d+ 个/.test(c.textOf("zip-structure")) && !/口令命中/.test(c.textOf("zip-crack")),
          },
          {
            op: "zipcrypto-mask",
            label: "ZipCrypto 4 位数字自动爆破（0000-9999）",
            params: { charset: "digits", len: 4, max: 20000 },
            adopt: true,
            when: (c) => /真加密条目 \d+ 个/.test(c.textOf("zip-structure"))
              && !/口令命中/.test(c.textOf("zip-crack")) && !/口令命中/.test(c.textOf("zipcrypto-mask")),
          },
        ]
      : [{ op: "file-identify", label: "格式识别" }]),
    { op: "a7z-list", label: "7-Zip 清单（内建引擎）", timeout: 30000 },
    { op: "a7z-extract", label: "7-Zip 解包（内建引擎）", params: { pwd: "", preview: 1200 }, timeout: 120000 },
    {
      op: "a7z-brute",
      label: "识别到加密 → 口令小字典自动爆破（内置 7-Zip）",
      params: {
        dict: "0\n1\n123\n1234\n12345\n123456\n1234567\n12345678\n123456789\n1234567890\npassword\npasswd\nadmin\nroot\ntoor\nflag\nctf\nqwerty\n111111\n000000\n666666\n888888\nabc123\n1qaz2wsx\nP@ssw0rd\npassword123\nguest\ntest\ntest123\n2023\n2024\n2025\n2026\nflag{123456}\n",
        max: 240,
      },
      timeout: 90000,
      adopt: true,
      when: (c) => {
        const l = c.textOf("a7z-list");
        const e = c.textOf("a7z-extract");
        const locked = /加密|口令|密码/.test(l) || /口令错误|0 字节|头部/.test(e);
        const solved = /✔/.test(e) && !/0 字节/.test(e);
        return locked && !solved;
      },
    },
    {
      op: "a7z-brute",
      label: "数字掩码自动爆破 0000-9999（内置 7-Zip，AES 用）",
      params: { mask: "?d?d?d?d", max: 10000 },
      timeout: 180000,
      adopt: true,
      when: (c) => {
        const l = c.textOf("a7z-list");
        const e = c.textOf("a7z-extract");
        const locked = /加密|口令|密码/.test(l) || /口令错误|0 字节|头部/.test(e);
        const solved = /✔/.test(e) && !/0 字节/.test(e);
        return locked && !solved && !/命中口令/.test(c.textOf("a7z-brute"));
      },
    },
    { op: "zip-nest", label: "嵌套压缩包递归解压（ZIP/AES/RAR/7z）", params: { maxDepth: 6, filenamePwd: true }, timeout: 60000 },
    {
      op: "zip-matryoshka",
      label: "套娃 ZIP 逐层解压（clue 钥匙）",
      params: { maxDepth: 600 },
      timeout: 30000,
      when: (c) => /\.zip\b/i.test(c.textOf("a7z-list")),
    },
    {
      op: "archive-notes",
      label: "同质文件归档分析（大量 txt）",
      timeout: 60000,
      when: (c) => ((c.textOf("a7z-list").match(/\.txt\b/gi) || []).length >= 6),
    },
    {
      op: "qr-batch",
      label: "批量二维码识别（多图）",
      timeout: 60000,
      when: (c) => ((c.textOf("a7z-list").match(/\.(png|jpe?g|gif|bmp|webp)\b/gi) || []).length >= 2),
    },
    {
      op: "imgtime-ascii",
      label: "图片时间戳转 ASCII",
      when: (c) => ((c.textOf("a7z-list").match(/\.(png|jpe?g|gif|bmp|webp)\b/gi) || []).length >= 2),
    },
    { op: "zlib-unpack", label: "裸流解压" },
    { op: "carve", label: "内嵌文件雕刻", params: { minSize: 256 } },
    { op: "strings", label: "可打印串", params: { min: 6, utf16: true, kw: "flag|ctf|pass|key", limit: 200 } },
  ],
};

DIRS["one-traffic"] = {
  name: "流量一键解题",
  icon: "globe",
  desc: "情报速览（网址/文件/工具/口令）→ 自动分流 → 主机画像 → 明文凭据 → 字节级对象导出 → TLS 指纹 → DNS 隧道 → 扫描识别 → 自动找 flag → USB HID → WebShell",
  accept: "pcap / pcapng",
  steps: () => [
    { op: "pcap-intel", label: "流量情报速览（网址 / 文件 / 工具 / 口令）" },
    { op: "pcap-autopilot", label: "流量一把梭" },
    { op: "pcap-hosts", label: "主机画像" },
    { op: "pcap-plaintext", label: "明文协议凭据" },
    { op: "pcap-objects", label: "传输对象导出", params: { min: 16, max: 40 } },
    { op: "pcap-tls", label: "TLS 指纹 / 证书" },
    { op: "pcap-dns-tunnel", label: "DNS 隧道还原" },
    { op: "pcap-recon", label: "扫描 / 爆破识别" },
    { op: "pcap-autoflag", label: "流量自动找 flag" },
    { op: "pcap-usb", label: "USB HID 键盘" },
    {
      op: "pcap-hid-mouse",
      label: "USB 鼠标轨迹",
      when: (c) => /USBPcap|链路类型 249|HID/.test(c.textOf("pcap-usb")) && !/未提取到/.test(c.textOf("pcap-usb")),
    },
    {
      op: "webshell-decrypt",
      label: "WebShell 流量解密",
      when: (c) => /POST|webshell|PHPSESSID|cmd=/i.test(c.textOf("pcap-plaintext") + c.textOf("pcap-objects")),
      maxBytes: 64 * 1024 * 1024,
    },
    { op: "pcap-strings", label: "全流量关键字" },
  ],
};

DIRS["one-log"] = {
  name: "日志一键解题",
  icon: "list",
  desc: "格式识别/归一化 → 状态码/IP/路径统计 → UA 指纹 → 上传落地外传 → 攻击链时间线 → 取证溯源（嫌疑 IP / 时间线 / IOC）→ SSH 认证 → 时间桶直方图",
  accept: "access.log / auth.log / JSON lines",
  steps: () => [
    { op: "log-format", label: "格式识别 / 归一化" },
    { op: "log-stats", label: "Web 日志统计" },
    { op: "log-ua", label: "UA 指纹 / 自动化" },
    { op: "log-upload", label: "上传 / 落地 / 外传" },
    { op: "log-attack-chain", label: "攻击链重建" },
    { op: "forensic-trace", label: "取证溯源（嫌疑 IP / 时间线 / IOC）" },
    { op: "log-auth", label: "认证日志 / 爆破" },
    { op: "log-histogram", label: "时间桶直方图" },
    { op: "log-timeline", label: "时间线 / 分帧外传" },
    { op: "log-json", label: "JSON 字段聚合" },
  ],
};

DIRS["one-audio"] = {
  name: "音频一键解题",
  icon: "waves",
  desc: "结构解析 → MP3Stego 隐写提取（自动口令，解出即报 flag）→ LSB 第 0/1 位 → 摩斯提取 → 频谱图（出图）→ 尾部字符串",
  accept: "wav / mp3 / flac",
  steps: ({ sub }) => [
    ...(sub === "mp3"
      ? [
          { op: "mp3-info", label: "MP3 帧 / ID3" },
          { op: "mp3stego-extract", label: "MP3Stego 隐写提取（自动口令）", params: { pw: "" } },
        ]
      : sub === "wav"
        ? [{ op: "wav-info", label: "WAV 结构" }]
        : [{ op: "file-identify", label: "格式识别" }]),
    { op: "audio-lsb", label: "音频 LSB 第 0 位", params: { bit: 0, ch: "all" }, when: () => sub === "wav" },
    { op: "audio-lsb", label: "音频 LSB 第 1 位", params: { bit: 1, ch: "all" }, when: () => sub === "wav" },
    { op: "audio-morse", label: "摩斯自动提取", when: () => sub === "wav" },
    { op: "spectrogram", label: "频谱图", params: { win: "2048", gain: 40, maxHz: 0, resize: 2 }, maxBytes: 40 * 1024 * 1024 },
    { op: "strings", label: "可打印串", params: { min: 6, utf16: true, kw: "flag|ctf|key|pass", limit: 200 } },
  ],
};

DIRS["one-video"] = {
  name: "动画 / 视频一键",
  icon: "film",
  desc: "GIF 结构 → 逐帧提取 → 帧差图 → APNG 帧 → 尾部字符串（帧序列到手后直接看「逐帧拼图」）",
  accept: "gif / apng",
  steps: ({ sub }) => [
    { op: "gif-meta", label: "GIF 结构速览", when: () => sub === "gif" },
    { op: "gif-frames", label: "GIF 帧提取", when: () => sub === "gif" },
    { op: "gif-diff", label: "GIF 帧差图", when: () => sub === "gif" },
    { op: "apng-frames", label: "APNG 帧提取", when: () => sub === "png" },
    { op: "strings", label: "可打印串", params: { min: 6, utf16: true, kw: "flag|ctf|key", limit: 150 } },
    { op: "carve", label: "尾部雕刻", params: { minSize: 256 } },
  ],
};

DIRS["one-doc"] = {
  name: "文档一键解题",
  icon: "doc",
  desc: "PDF 对象流 / Office 拆包取正文与媒体 / OLE 旧格式 → 隐藏字符串 → 内嵌文件雕刻",
  accept: "pdf / docx / xlsx / pptx / doc",
  steps: ({ sub }) => [
    ...(sub === "pdf"
      ? [{ op: "pdf-structure", label: "PDF 结构 / 内嵌对象" }]
      : sub === "office"
        ? [{ op: "office-unpack", label: "Office 拆包", params: { text: true, media: true } }]
        : sub === "ole"
          ? [{ op: "ole-doc", label: "OLE 复合文档" }]
          : [{ op: "file-identify", label: "格式识别" }]),
    { op: "strings", label: "可打印串", params: { min: 5, utf16: true, kw: "flag|ctf|key|pass", limit: 300 } },
    { op: "carve", label: "内嵌文件雕刻", params: { minSize: 256 } },
  ],
};

DIRS["one-file"] = {
  name: "未知文件一键",
  icon: "file",
  desc: "类型识别（含 .eml / 鼠标脚本）→ 区块熵图 → 可打印串 → 邮件研判 / 鼠标点阵 → zlib 隐藏数据修复 → 内嵌文件雕刻 → PE/ELF 头（按类型）",
  accept: "任意二进制",
  steps: ({ sub }) => [
    { op: "file-identify", label: "类型识别" },
    { op: "eml-analyze", label: "钓鱼邮件研判（.eml）", when: () => sub === "eml" },
    { op: "mouse-script", label: "鼠标录制脚本 → 点阵 PNG", when: () => sub === "mousescript" },
    { op: "entropy-scan", label: "区块熵 / 内嵌" , params: { win: 1024, minSize: 256 }, maxBytes: 96 * 1024 * 1024 },
    { op: "strings", label: "可打印串", params: { min: 6, utf16: true, kw: "flag|ctf|key|pass|http|MoveTo", limit: 300 } },
    { op: "pe-info", label: "PE 头", when: () => sub === "pe" },
    { op: "elf-info", label: "ELF 头", when: () => sub === "elf" },
    { op: "zlib-offset-fix", label: "zlib 偏移 / 隐藏数据修复" },
    { op: "carve", label: "内嵌文件雕刻", params: { minSize: 256 } },
    { op: "hexview", label: "十六进制开头", maxBytes: 8 * 1024 * 1024 },
  ],
};

DIRS["one-memory"] = {
  name: "内存镜像一键",
  icon: "memory",
  desc: "镜像格式识别 → 关键字快筛（flag/密码/token/邮箱）→ 内嵌文件雕刻",
  accept: "raw / LiME / dmp",
  steps: () => [
    { op: "mem-image-identify", label: "格式识别" },
    { op: "mem-strings-triage", label: "关键字快筛", params: { min: 6, limit: 512 } },
    { op: "carve", label: "内嵌文件雕刻", params: { minSize: 512 }, maxBytes: 256 * 1024 * 1024 },
  ],
};

DIRS["one-win"] = {
  name: "Windows 取证一键",
  icon: "computer",
  desc: "EVTX 事件日志快读 → 可打印串（UTF-16 优先）→ 内嵌文件雕刻",
  accept: "evtx / lnk / reg",
  steps: ({ sub }) => [
    { op: "evtx-strings", label: "EVTX 快读", when: () => sub === "evtx" },
    { op: "strings", label: "可打印串", params: { min: 6, utf16: true, kw: "flag|ctf|pass|user|http", limit: 300 } },
    { op: "carve", label: "内嵌文件雕刻", params: { minSize: 256 } },
  ],
};

/* ================= 方向调度 ================= */

export function routeFile(bytes, name = "") {
  const sub = subKind(bytes, name);
  const d = detectFile(bytes, name);
  let dir = "one-file";
  if (isImage(sub)) dir = sub === "gif" ? "one-video" : "one-image";
  else if (isArchive(sub) || sub === "office") dir = sub === "office" ? "one-doc" : "one-archive";
  else if (isAudio(sub)) dir = "one-audio";
  else if (sub === "mkv" || sub === "avi") dir = "one-video";
  else if (isTraffic(sub)) dir = "one-traffic";
  else if (sub === "memdump") dir = "one-memory";
  else if (["pdf", "ole", "rtf", "office"].includes(sub)) dir = "one-doc";
  else if (["evtx"].includes(sub)) dir = "one-win";
  else if (sub === "unknown" && d.isText) return { dir: "one-text", sub: "text", label: d.label };
  if (sub === "eml") return { dir, sub, label: "邮件 .eml" };
  if (sub === "mousescript") return { dir, sub, label: "按键精灵鼠标录制脚本" };
  return { dir, sub, label: d.label };
}

/** 生成某个方向的元信息（供 hub 页展示卡片） */
export function oneDirs() {
  return Object.entries(DIRS).map(([id, d]) => ({
    id,
    name: d.name,
    icon: d.icon,
    desc: d.desc,
    accept: d.accept,
  }));
}

export function dirMeta(id) {
  const d = DIRS[id];
  return d ? { id, name: d.name, icon: d.icon, desc: d.desc, accept: d.accept } : null;
}

/* ================= 文件类一键操作 ================= */

function makeFileOp(id) {
  const def = DIRS[id];
  register({
    id,
    cat: "onestep",
    name: def.name,
    desc: def.desc,
    tags: ["hot", "ctf", "oneclick"],
    kind: "file",
    fileCount: 1,
    autoRun: true,
    params: [],
    runFile: async (bytes, p, ctx) => {
      const info = subKind(bytes, ctx?.name || "");
      const det = detectFile(bytes, ctx?.name || "");
      const meta = {
        name: ctx?.name || "",
        size: bytes.length,
        label: `${det.label}${info && info !== "unknown" ? " · " + info : ""}`,
        sub: info,
      };
      const steps = def.steps({ sub: info, bytes, name: ctx?.name || "" });
      const results = await runChain(steps, bytes, ctx || {}, null);
      return {
        text: reportText(def, meta, results),
        html: reportHtml(def, meta, results),
        files: collectFiles(results),
      };
    },
  });
}

for (const id of Object.keys(DIRS)) makeFileOp(id);

/* 万能一键：不跳转，就地按类型跑对应链 */
register({
  id: "one-auto",
  cat: "onestep",
  name: "万能一键（自动认类型）",
  desc: "丢进任意文件：先按魔数判类型，再自动选用对应方向的一键链跑完。不知道用哪个入口时用这个。",
  tags: ["hot", "ctf", "oneclick"],
  kind: "file",
  fileCount: 1,
  autoRun: true,
  params: [],
  runFile: async (bytes, p, ctx) => {
    const name = ctx?.name || "";
    const r = routeFile(bytes, name);
    if (r.dir === "one-text") {
      return {
        text: [
          `识别为文本（${r.label}），请改用「文本一键解题」粘贴内容，或直接把 .txt 拖到首页。`,
          "",
          "文本方向会跑：无密钥求解 → 零宽 → 空白 → 乱码 → Base64→压缩 → 中文花式编码。",
        ].join("\n"),
      };
    }
    const def = DIRS[r.dir];
    const info = subKind(bytes, name);
    const det = detectFile(bytes, name);
    const meta = { name, size: bytes.length, label: `${det.label} · 路由到 ${def.name}`, sub: info };
    const steps = def.steps({ sub: info, bytes, name });
    const results = await runChain(steps, bytes, ctx || {}, null);
    return {
      text: reportText(def, meta, results),
      html: reportHtml(def, meta, results),
      files: collectFiles(results),
    };
  },
});

/* ================= 文本一键 ================= */

function looksLike(text, re) { return re.test(String(text || "")); }
function textPrecheck(src) {
  const flat = String(src || "").trim();
  let b64Head = "", hexHead = "";
  if (/^[A-Za-z0-9+/=\s]{24,}$/.test(flat)) {
    const b = bytesFromBase64(flat.replace(/\s+/g, ""));
    if (b && b.length >= 4) b64Head = hexOf(b.subarray(0, 4));
  }
  if (/^(?:0x)?[0-9a-fA-F\s]{24,}$/.test(flat)) {
    const h = flat.replace(/0x/gi, "").replace(/[^0-9a-fA-F]/g, "");
    hexHead = (h.length % 2 ? h.slice(0, -1) : h).slice(0, 8).toLowerCase();
  }
  return { b64Head, hexHead };
}

register({
  id: "one-text",
  cat: "onestep",
  name: "文本一键解题",
  desc: "粘贴密文：无密钥求解 → 零宽 / 空白隐写 → 乱码还原 → Base64→压缩流 → 中文花式编码（社核/八卦/盲文/佛曰，按字符集自动启用）",
  tags: ["hot", "ctf", "oneclick"],
  kind: "text",
  defaultDir: "run",
  params: [
    { key: "crib", label: "目标特征（可选）", type: "text", default: "flag" },
  ],
  run: async (text, p) => {
    const src = String(text || "");
    if (!src.trim()) return { text: "请先粘贴要解的文本。" };

    const steps = [
      { op: "auto-solve", label: "无密钥求解", dir: "run", params: { crib: p.crib || "flag", top: 6 } },
      { op: "zero-width", label: "零宽字符", dir: "decode" },
      { op: "whitespace-stego", label: "空白字符隐写", dir: "decode" },
      { op: "mojibake-fix", label: "乱码还原", dir: "run" },
      { op: "base64-decompress", label: "Base64 → 压缩流", dir: "decode" },
    ];
    if (looksLike(src, /[富强民主文明和谐自由平等公正法治爱国敬业诚信友善]{6,}/)) {
      steps.push({ op: "social-credit", label: "社会主义核心价值观", dir: "decode" });
    }
    if (looksLike(src, /[☰☱☲☳☴☵☶☷乾坤震巽坎离艮兑]{3,}/)) {
      steps.push({ op: "bagua", label: "八卦编码", dir: "decode" });
    }
    if (looksLike(src, /[\u2800-\u28ff]{3,}/)) {
      steps.push({ op: "braille", label: "盲文", dir: "decode" });
    }
    if (detectBuddha(src)) steps.push({ op: "buddha", label: "佛曰", dir: "decode" });
    if (looksLike(src, /^[.\-−·_\s/|]{12,}$/)) steps.push({ op: "morse", label: "摩斯电码", dir: "decode" });
    if (looksLike(src, /^[A-Za-z0-9+/]{40,}={0,2}$/)) steps.push({ op: "base64", label: "Base64", dir: "decode" });
    {
      const pc = textPrecheck(src);
      if (/^(?:504b0304|504b0506|52617221|377abcaf|1f8b)/i.test(pc.b64Head)) {
        steps.push({ op: "b64-archive", label: "Base64 → 压缩包（RAR/ZIP/7z）", dir: "run" });
      }
      if (/^(?:03f30d0a|330d0d0a|420d0d0a|550d0d0a|610d0d0a|6f0d0d0a|504b0304|52617221|89504e47)/i.test(pc.hexHead)) {
        steps.push({ op: "hex-to-file", label: "十六进制 → 文件（PY/PYC）", dir: "run" });
      }
    }
    if (looksLike(src, /^[a-fA-F0-9]{28,}$/)) steps.push({ op: "hash-identify", label: "哈希类型", dir: "run" });

    const results = [];
    for (const s of steps) {
      const op = getOp(s.op);
      const label = s.label || op?.name || s.op;
      if (!op) { results.push({ label, opId: s.op, state: "miss", ms: 0, text: "（未注册）", files: [] }); continue; }
      const dir = s.dir || (op.decode ? "decode" : op.run ? "run" : "encode");
      const t0 = performance.now();
      try {
        const res = await runOp(op, dir, src, s.params || {});
        results.push({ label, opId: op.id, state: "ok", ms: res.ms || performance.now() - t0, text: res.text || "", files: res.files || [] });
      } catch (e) {
        results.push({ label, opId: op.id, state: "fail", ms: performance.now() - t0, text: `执行失败：${e?.message || e}`, files: [] });
      }
    }

    const meta = { name: "粘贴文本", size: new TextEncoder().encode(src).length, label: `文本 · ${src.length} 字符` };
    const def = { name: "文本一键解题" };
    return { text: reportText(def, meta, results), html: reportHtml(def, meta, results), files: collectFiles(results) };
  },
});
