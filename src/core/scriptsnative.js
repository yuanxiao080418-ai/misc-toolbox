/*
 * scriptsnative.js — 脚本库「全部内置」补齐模块。
 *
 * 桌面脚本目录里原先还有 13 个能力只能复制命令到 Python 运行；这里把它们全部做成浏览器原生操作：
 *   b64-archive       Base64 → 自动识别并解出 RAR / ZIP / 7z（原 Base64解码保存为RAR / 转ZIP）
 *   hex-to-file       十六进制 → 还原文件 / PYC 头解析（原 十六进制转PY文件）
 *   zip-matryoshka    套娃 ZIP 逐层解压（同层 clue.txt 读钥匙，纯 JS ZipCrypto）
 *   zip-nest          嵌套压缩包递归解压（ZIP/ZipCrypto/AES、RAR、7z，内置 7-Zip）
 *   zlib-offset-fix   隐藏数据提取修复（0x25 长度 + 0x2D zlib，全文件 zlib 流扫描）
 *   archive-notes     同质文件归档分析（499 个同名 txt / 音符题 RAR）
 *   qr-batch          批量二维码识别（ZIP 内多图按名排序，内置 zxing）
 *   mouse-script      按键精灵鼠标录制脚本 → 点阵 PNG（内置 PNG 编码器）
 *   imgtime-ascii     图片时间戳转 ASCII（ZIP 扩展时间 / 时间戳列表）
 *   eml-analyze       .eml 钓鱼邮件研判（认证结果、伪造迹象、URL/附件/关键词）
 *   forensic-trace    取证溯源分析（Web 日志 / 认证日志 / Windows 事件 / pcap）
 *   pcap-autoflag     流量自动找 flag（全流扫描 + pcap-intel 合并）
 */
import { register, getOp } from "./registry.js";
import { parseZip, zipEntryData } from "./archive.js";
import { call7z } from "./archive7z.js";
import { getZxing } from "./qr.js";
import { parseCapture, buildStreams } from "./traffic.js";
import {
  bytesStr, bytesStrLossy, strBytes, hexOf, fmtSize, crc32, adler32, md5,
  bytesFromBase64, inflateZlib, gzipInflate, bytePreview, printableRatio, concatBytes,
} from "./util.js";

/* ================= 公共小工具 ================= */

const FLAG_RE = /\b(?:NSSCTF|flag|FLAG|ctf|CTF|FSCTF|DASCTF|ISCC|HNCTF|BUUCTF|CTFshow|GEEK|NPUCTF|SWPUCTF|SUCTF|0xGame|key|secret)\{[^{}\r\n]{1,200}\}/g;
const FLAG_T = /\b(?:NSSCTF|flag|FLAG|ctf|CTF|FSCTF|DASCTF|ISCC|HNCTF|BUUCTF|CTFshow|GEEK|NPUCTF|SWPUCTF|SUCTF|0xGame|key|secret)\{[^{}\r\n]{1,200}\}/;

function findFlags(text) {
  const out = [];
  if (!text) return out;
  for (const m of String(text).matchAll(FLAG_RE)) {
    if (!out.includes(m[0])) out.push(m[0]);
    if (out.length >= 30) break;
  }
  return out;
}

function decodeAny(bytes) {
  for (const enc of ["utf-8", "gbk", "big5"]) {
    try { return new TextDecoder(enc, { fatal: true }).decode(bytes); } catch { /* next */ }
  }
  return bytesStrLossy(bytes);
}

function sniffKind(b) {
  if (!b || !b.length) return "empty";
  const h = hexOf(b.subarray(0, 12));
  if (h.startsWith("504b0304") || h.startsWith("504b0506") || h.startsWith("504b0708")) return "zip";
  if (h.startsWith("526172211a07")) return "rar";
  if (h.startsWith("377abcaf271c")) return "7z";
  if (h.startsWith("1f8b")) return "gzip";
  if (h.startsWith("425a68")) return "bzip2";
  if (h.startsWith("fd377a585a00")) return "xz";
  if (h.startsWith("28b52ffd")) return "zstd";
  if (h.startsWith("89504e470d0a1a0a")) return "png";
  if (h.startsWith("ffd8ff")) return "jpeg";
  if (h.startsWith("47494638")) return "gif";
  if (h.startsWith("424d")) return "bmp";
  if (h.startsWith("25504446")) return "pdf";
  if (h.startsWith("7f454c46")) return "elf";
  if (h.startsWith("4d5a")) return "pe";
  if (b.length >= 24) {
    const m = new DataView(b.buffer, b.byteOffset, 24).getUint32(0, false);
    if (m === 0xa1b2c3d4 || m === 0xd4c3b2a1 || m === 0xa1b23c4d || m === 0x4d3cb2a1) return "pcap";
    if (m === 0x0a0d0d0a) return "pcapng";
  }
  return "bin";
}

const EXT_OF = { zip: ".zip", rar: ".rar", "7z": ".7z", gzip: ".gz", png: ".png", jpeg: ".jpg", gif: ".gif", bmp: ".bmp", pdf: ".pdf", bin: ".bin" };
const naturalCmp = (a, b) => String(a).localeCompare(String(b), "en", { numeric: true, sensitivity: "base" });
const stemOf = (name) => String(name).split(/[\\/]/).pop().replace(/\.[^.]+$/, "");
const baseOf = (name) => String(name).split(/[\\/]/).pop();
const isTextyBytes = (b) => printableRatio(b.subarray(0, 2048)) > 0.82 || /\.(txt|md|log|json|xml|csv|html?|php|js|py|sh|ini|conf|eml|yml|yaml)$/i.test("");

/* ================= 1) Base64 → 压缩包（RAR / ZIP / 7z） ================= */

function cleanB64(text) {
  let s = String(text || "").trim();
  s = s.replace(/^data:[^,]*,/i, "");
  s = s.replace(/-/g, "+").replace(/_/g, "/").replace(/[^A-Za-z0-9+/=]/g, "");
  return s;
}

register({
  id: "b64-archive",
  cat: "archive",
  name: "Base64 → 压缩包（RAR / ZIP / 7z 自动解）",
  desc: "粘贴一段 Base64（或 data URI），自动还原二进制并识别容器：ZIP 直接列条目解出文件与文本内容，RAR/7z 走内置 7-Zip 引擎；同时扫描 flag。对应原脚本「Base64解码保存为RAR」「Base64解码转ZIP」。",
  tags: ["base64", "rar", "zip", "脚本内置"],
  kind: "text",
  params: [
    { key: "preview", label: "文本条目预览字节", type: "number", default: 600 },
    { key: "keep", label: "最多导出文件数", type: "number", default: 20 },
  ],
  run: async (text, p, ctx) => {
    const b64 = cleanB64(text);
    if (b64.length < 8) return { text: "请粘贴 Base64 字符串（允许换行、空格或 data:...;base64, 前缀）。" };
    const dec = bytesFromBase64(b64);
    if (!dec || !dec.length) return { text: "Base64 解码失败：请检查字符串是否完整。" };
    const kind = sniffKind(dec);
    const prevN = Math.max(0, Math.min(4000, Number(p.preview) || 600));
    const keep = Math.max(1, Math.min(100, Number(p.keep) || 20));
    const lines = [`Base64 解码：${b64.length} 字符 → ${dec.length} 字节　识别类型 ${kind}`];
    const files = [{ name: "decoded" + (EXT_OF[kind] || ".bin"), mime: "application/octet-stream", bytes: dec }];
    const flags = new Set(findFlags(bytesStrLossy(dec)));

    if (kind === "zip") {
      let z;
      try { z = parseZip(dec); } catch (e) { return { text: `识别为 ZIP 但解析失败：${e.message}` }; }
      const entries = z.entries.filter((e) => !/\/$/.test(e.name));
      lines.push(`ZIP 条目 ${entries.length} 个，注释 ${z.comment ? JSON.stringify(z.comment.slice(0, 80)) : "无"}`);
      let ok = 0, locked = 0, shown = 0;
      for (const e of entries) {
        const d = await zipEntryData(dec, e, "");
        if (!d) {
          locked++;
          lines.push(`  🔒 ${e.name}  ${fmtSize(e.uncompSize)}（${e.method === 99 ? "AES 加密" : "加密/不支持的方法"}，用「压缩包口令爆破」或「嵌套压缩包递归解压」）`);
          continue;
        }
        ok++;
        lines.push(`  ✔ ${e.name}  ${fmtSize(d.length)}（${e.method === 0 ? "store" : e.method === 8 ? "deflate" : "方法 " + e.method}）`);
        const txt = !/\.(png|jpe?g|gif|bmp|webp|zip|rar|7z|gz|pdf|exe|dll|so|class)$/i.test(e.name) && printableRatio(d.subarray(0, 2048)) > 0.8;
        if (txt && prevN > 0 && shown < 8) {
          const batch = findFlags(decodeAny(d)); for (const f of batch) flags.add(f);
          lines.push("      " + bytePreview(d, prevN).replace(/\n/g, "\n      "));
          shown++;
        }
        if (files.length <= keep + 1) files.push({ name: baseOf(e.name) || "file.bin", mime: "application/octet-stream", bytes: d });
      }
      lines.push("", `可读 ${ok} 个 / 加密或失败 ${locked} 个`);
    } else if (kind === "gzip") {
      try {
        const d = await gzipInflate(dec);
        lines.push(`GZIP 解压：${fmtSize(d.length)}`, "", bytePreview(d, Math.max(prevN, 1200)));
        for (const f of findFlags(decodeAny(d))) flags.add(f);
        files.push({ name: "gunzip.bin", mime: "application/octet-stream", bytes: d });
      } catch (e) { lines.push("GZIP 解压失败：" + e.message); }
    } else if (kind === "rar" || kind === "7z") {
      try {
        const r = await call7z({ bytes: dec, name: "input." + kind, argv: ["x", "%IN%", "-o%OUT%", "-y", "-bso0", "-bsp0"], timeout: 120000 });
        const hit = r.hits && r.hits[0];
        if (!hit) lines.push("内置 7-Zip 引擎未返回结果。");
        else if (hit.code !== 0 && !(hit.out || []).length) lines.push(`${kind.toUpperCase()} 解包失败（退出码 ${hit.code}，可能需要口令）：${String(hit.log || "").slice(-300)}`);
        else {
          const outs = (hit.out || []).filter((o) => o.buf);
          lines.push(`${kind.toUpperCase()} 用内置 7-Zip 解出 ${outs.length} 项：`, "");
          let shown = 0;
          for (const o of outs.slice(0, 60)) {
            lines.push(`  ✔ ${o.path}  ${fmtSize((o.buf || []).length)}`);
            if (shown < 6 && printableRatio((o.buf || new Uint8Array(0)).subarray(0, 1024)) > 0.8) {
              lines.push("      " + bytePreview(o.buf, prevN).replace(/\n/g, "\n      "));
              shown++;
              for (const f of findFlags(decodeAny(o.buf))) flags.add(f);
            }
            if (files.length <= keep + 1) files.push({ name: baseOf(o.path) || "file.bin", mime: "application/octet-stream", bytes: o.buf });
          }
        }
      } catch (e) {
        lines.push(`${kind.toUpperCase()} 需要内置 7-Zip 引擎（浏览器页面内可用）：${e.message}`);
      }
    } else {
      lines.push("未识别为常见压缩包；前 64 字节：", "", bytePreview(dec, 64));
    }
    if (flags.size) lines.push("", "★ Flag：" + [...flags].join("  |  "));
    return { text: lines.join("\n"), files };
  },
});

/* ================= 2) 十六进制 → 文件（PY / PYC） ================= */

const PYC_MAGIC = {
  "03f30d0a": "Python 2.7", "ee0c0d0a": "Python 3.4", "160d0d0a": "Python 3.5",
  "330d0d0a": "Python 3.6", "420d0d0a": "Python 3.7", "550d0d0a": "Python 3.8",
  "610d0d0a": "Python 3.9", "6f0d0d0a": "Python 3.10", "a70d0d0a": "Python 3.11",
  "cb0d0d0a": "Python 3.12", "f30d0d0a": "Python 3.13",
};

register({
  id: "hex-to-file",
  cat: "filefmt",
  name: "十六进制 → 文件（PY / PYC 还原）",
  desc: "把十六进制串（可带 0x / 空格 / 换行）还原成二进制文件，自动判断是 Python 源码还是 .pyc 字节码：解析 pyc magic / 头部字段并抽取内嵌字符串，可下载 output.py / output.pyc。",
  tags: ["hex", "pyc", "脚本内置"],
  kind: "text",
  params: [],
  run: (text, p, ctx) => {
    const cleaned = String(text || "").replace(/\\x/gi, " ").replace(/0x/gi, " ").replace(/[^0-9a-fA-F]/g, "");
    if (cleaned.length < 2) return { text: "请粘贴十六进制串（例如 03f30d0a...）。" };
    let hex = cleaned;
    if (hex.length % 2) hex = hex.slice(0, -1);
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);

    const magic8 = hexOf(bytes.subarray(0, 8));
    const magic4 = hexOf(bytes.subarray(0, 4));
    const isPyc = bytes.length >= 16 && (PYC_MAGIC[magic4] || (bytes[2] === 0x0d && bytes[3] === 0x0a));
    const txt = isPyc ? "" : decodeAny(bytes);
    const isPySrc = !isPyc && bytes.length < 4 * 1024 * 1024 && printableRatio(bytes.subarray(0, 2048)) > 0.9
      && /(^|\n)\s*(?:#!|#.*coding|import\s+\w|from\s+\w+\s+import|def\s+\w+\s*\(|class\s+\w+|print\s*\()/.test(txt);
    const kind = sniffKind(bytes);
    const lines = [`十六进制还原：${hex.length} 个 hex 字符 → ${bytes.length} 字节`, `识别：${isPyc ? "Python 字节码 .pyc（" + (PYC_MAGIC[magic4] || "magic " + magic4) + "）" : isPySrc ? "Python 源码 .py" : kind}`];

    let outName = "output.bin", mime = "application/octet-stream";
    if (isPyc) {
      outName = "output.pyc"; mime = "application/octet-stream";
      const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      const flagsOrMtime = dv.getUint32(4, true), tail = dv.getUint32(8, true);
      lines.push(`头部：magic ${magic4}　字段1 ${flagsOrMtime}（0x${flagsOrMtime.toString(16)}）　字段2 ${tail}`);
      if (PYC_MAGIC[magic4]) lines.push("提示：.pyc 是 marshal 字节码，本工具已抽出常量/标识符字符串；反编译可用 uncompyle6 / decompyle3，或先看字符串线索。");
    } else if (isPySrc) {
      outName = "output.py"; mime = "text/x-python;charset=utf-8";
    } else if (EXT_OF[kind]) {
      outName = "output" + EXT_OF[kind];
      if (kind === "zip") mime = "application/zip";
      else if (/^png|jpeg|gif|bmp/.test(kind)) mime = "image/" + (kind === "jpeg" ? "jpeg" : kind);
    }

    if (isPyc || isPySrc || printableRatio(bytes.subarray(0, 1024)) < 0.6) {
      lines.push("", "前 64 字节：", bytePreview(bytes, 64));
    }
    if (isPySrc && txt.length <= 20000) lines.push("", "源码预览：", txt);
    else if (isPyc) {
      const strs = [];
      const seen = new Set();
      for (const m of bytesStrLossy(bytes).matchAll(/[\x20-\x7e]{4,}/g)) {
        const v = m[0];
        if ((/^[A-Za-z_][A-Za-z0-9_ .:,\-]{3,}$/.test(v) || /[A-Za-z]{3,}/.test(v)) && !seen.has(v)) { seen.add(v); strs.push(v); }
        if (strs.length >= 40) break;
      }
      if (strs.length) lines.push("", `内嵌字符串（${strs.length} 条）：`, strs.join("  |  "));
    } else {
      const strs = [];
      for (const m of bytesStrLossy(bytes).matchAll(/[\x20-\x7e]{5,}/g)) { if (strs.length < 20 && !strs.includes(m[0])) strs.push(m[0]); }
      if (strs.length) lines.push("", "可打印串：" + strs.join("  |  "));
    }
    const flags = findFlags(bytesStrLossy(bytes));
    if (flags.length) lines.push("", "★ Flag：" + flags.join("  |  "));
    return { text: lines.join("\n"), files: [{ name: outName, mime, bytes }] };
  },
});

/* ================= 3) 套娃 ZIP 逐层解压 ================= */

const KEY_PATS = [
  /钥匙\s*[:：=＝是]\s*([^\s，。；;]+)/,
  /(?:password|passwd|pwd|key)\s*[:=：]\s*(\S+)/i,
];
function matchKey(text) {
  for (const re of KEY_PATS) {
    const m = String(text || "").match(re);
    if (m) { const c = m[1].replace(/[。、.,;]+$/, "").trim(); if (c && c.length <= 64) return c; }
  }
  return "";
}
function guessKeyNames(names, nestedName, prevPwd) {
  const out = [];
  const add = (v, src) => { if (v && !out.some((x) => x.pw === v)) out.push({ pw: v, src }); };
  for (const name of names) {
    const stem = stemOf(name);
    if (!stem) continue;
    add(stem, "条目名去扩展名");
    add(stem.replace(/layer/gi, "doll"), "layer→doll");
    add(stem.replace(/layer_?/gi, ""), "去掉 layer");
    const m = stem.match(/^(.*?)(\d+)$/);
    if (m) add(m[1] + m[2].replace(/^0+(?=\d)/, ""), "数字去前导零");
  }
  if (nestedName) { const s = stemOf(nestedName); add(s, "内层压缩包名"); add(s.replace(/layer/gi, "doll"), "内层名 layer→doll"); }
  if (prevPwd) {
    const m = String(prevPwd).match(/^(.*?)(\d+)$/);
    if (m) {
      const n = parseInt(m[2], 10) - 1;
      if (n >= 0) add(m[1] + String(n).padStart(m[2].length, "0"), "上一把钥匙递减");
    }
  }
  return out;
}

register({
  id: "zip-matryoshka",
  cat: "archive",
  name: "套娃 ZIP 逐层解压（自动读 clue 钥匙）",
  desc: "一层 ZIP 套一层 ZIP，钥匙写在同一层的 clue.txt / README 里：自动读提示（或按压缩包名 / 上一把钥匙递减推断）逐层解开，直到最后一层，列出最终文件、预览并抽 flag。纯 JS ZipCrypto，不依赖 7z/外部工具。",
  tags: ["zip", "套娃", "递归", "脚本内置"],
  kind: "file",
  params: [
    { key: "pwd", label: "最外层口令（空 = 从包内文本推断）", type: "text", default: "" },
    { key: "maxDepth", label: "最多解几层", type: "number", default: 1500 },
    { key: "preview", label: "最终文本预览字节", type: "number", default: 800 },
  ],
  runFile: async (bytes, p, ctx) => {
    const maxDepth = Math.max(1, Math.min(5000, Number(p.maxDepth) || 1500));
    const prevN = Math.max(0, Math.min(4000, Number(p.preview) || 800));
    const name = (ctx && ctx.name) || "input.zip";
    let cur = bytes;
    let pwd = String(p.pwd || "");
    let pwdSrc = pwd ? "手动指定" : "";
    const trace = [];
    const keys = [];
    let depth = 0, finalEntries = [], finalPwd = pwd, error = "";

    for (depth = 0; depth <= maxDepth; depth++) {
      let z;
      try { z = parseZip(cur); } catch (e) { error = `第 ${depth} 层不是有效 ZIP：${e.message}`; break; }
      const entries = [];
      for (const e of z.entries) {
        if (/\/$/.test(e.name)) continue;
        let data = null;
        if (!e.encrypted) data = await zipEntryData(cur, e, "");
        else if (pwd) data = await zipEntryData(cur, e, pwd);
        entries.push({ name: e.name, data, enc: e.encrypted, method: e.method });
      }
      const nested = entries.filter((x) => /\.zip$/i.test(x.name));
      if (!nested.length) { finalEntries = entries; finalPwd = pwd; break; }
      if (depth >= maxDepth) { error = `达到最大层数 maxDepth=${maxDepth}（最后停在 ${nested[0].name}）`; break; }

      const target = nested[0];
      let nextPwd = "", nextSrc = "", data = null;
      // 1) 同层明文提示文本
      for (const x of entries) {
        if (!x.data || !/\.(txt|md|log)$/i.test(x.name)) continue;
        const k = matchKey(decodeAny(x.data));
        if (k) { nextPwd = k; nextSrc = x.name; break; }
      }
      // 2) 用本层口令（若是钥匙）解；3) 名称/递减推断
      const cands = [];
      if (nextPwd) cands.push({ pw: nextPwd, src: nextSrc });
      if (pwd) cands.push({ pw: pwd, src: "沿用上一层钥匙" });
      // 先尝试同一层文本里推断出的钥匙
      if (nextPwd) {
        data = await zipEntryData(cur, target.e || z.entries.find((e) => e.name === target.name), nextPwd);
      }
      if (!data) {
        const guesses = guessKeyNames(entries.map((x) => x.name), target.name, pwd);
        for (const g of guesses) cands.push(g);
      }
      for (const c of cands) {
        if (data) break;
        if (!c.pw) continue;
        const e = z.entries.find((x) => x.name === target.name);
        data = await zipEntryData(cur, e, c.pw);
        if (data) { nextPwd = c.pw; nextSrc = c.src; }
      }
      if (!data) {
        error = `第 ${depth + 1} 层找不到能解开 ${target.name} 的钥匙（候选：${cands.map((c) => JSON.stringify(c.pw)).slice(0, 8).join("、") || "无"}）`;
        break;
      }
      if (!nextPwd) { nextPwd = pwd; nextSrc = "沿用"; }
      if (keys.length < 12 || depth < 3) keys.push(`第 ${depth + 1} 层 → 钥匙 ${nextPwd}（${nextSrc}）`);
      trace.push({ depth: depth + 1, names: entries.map((x) => x.name).slice(0, 6), key: nextPwd, src: nextSrc, from: target.name });
      cur = data;
      pwd = nextPwd;
      if (depth % 40 === 39) await new Promise((r) => setTimeout(r, 0));
    }

    const lines = [`套娃 ZIP 逐层解压：${name}　${fmtSize(bytes.length)}`];
    if (error) lines.push(`⚠ ${error}`);
    lines.push(`共向下解开 ${trace.length} 层${finalEntries.length ? "，已到底" : ""}${finalPwd && trace.length ? `　最后一把钥匙 ${finalPwd}` : ""}`);
    // 层轨迹：前 8 层 + 后 3 层
    const tr = trace.length <= 12 ? trace : [...trace.slice(0, 8), null, ...trace.slice(-3)];
    for (const t of tr) {
      if (!t) { lines.push(`  …（中间省略 ${trace.length - 11} 层）`); continue; }
      lines.push(`  第 ${t.depth} 层：内含 [${t.names.join(", ")}] → 解 ${t.from} 的钥匙 ${t.key}（${t.src}）`);
    }
    const files = [];
    let flagSet = new Set();
    if (finalEntries.length) {
      lines.push("", `到底内容（第 ${trace.length + 1} 层，${finalEntries.length} 个条目）：`);
      let shown = 0, okN = 0;
      for (const x of finalEntries) {
        if (!x.data) {
          lines.push(`  🔒 ${x.name}（加密，口令不对或 AES；最后钥匙 ${finalPwd || "无"}）`);
          continue;
        }
        okN++;
        lines.push(`  ✔ ${x.name}  ${fmtSize(x.data.length)}`);
        for (const f of findFlags(decodeAny(x.data))) flagSet.add(f);
        const texty = printableRatio(x.data.subarray(0, 2048)) > 0.8 || /\.(txt|md|log|json|xml|html?|php|py|sh|csv)$/i.test(x.name);
        if (texty && shown < 8 && prevN > 0) {
          lines.push("      " + bytePreview(x.data, prevN).replace(/\n/g, "\n      "));
          shown++;
        }
        if (files.length < 25) files.push({ name: baseOf(x.name) || "file.bin", mime: texty ? "text/plain;charset=utf-8" : "application/octet-stream", bytes: x.data });
      }
      lines.push("", `最终可读 ${okN}/${finalEntries.length} 个`);
    }
    for (const f of findFlags(lines.join("\n"))) flagSet.add(f);
    if (flagSet.size) lines.push("", "★ Flag：" + [...flagSet].join("  |  "));
    if (error && !finalEntries.length) lines.push("", "建议：确认最外层口令（参数 pwd），或先看该层 clue 文本；若某层是 AES 加密，用「嵌套压缩包递归解压」（内置 7-Zip）。");
    return { text: lines.join("\n"), files };
  },
});

/* ================= 4) 嵌套压缩包递归解压（含 AES / RAR / 7z） ================= */

const ARCHIVE_KINDS = new Set(["zip", "rar", "7z", "gzip"]);
function isArchiveBytes(b) { return ARCHIVE_KINDS.has(sniffKind(b)); }

function nestCandidates(item, userPwds, useFilename) {
  const out = [];
  const add = (v, src) => {
    v = String(v == null ? "" : v);
    if (!out.some((x) => x.pw === v)) out.push({ pw: v, src });
  };
  for (const p of userPwds) if (p) add(p, "手填口令");
  if (useFilename) {
    for (const nm of [item.path, item.name]) {
      const base = baseOf(nm || "");
      const stem = stemOf(base);
      if (!stem) continue;
      add(stem, "文件名去扩展名");
      add(base, "文件名");
      add(stem.toLowerCase(), "文件名小写");
      add(stem.toUpperCase(), "文件名大写");
      add(stem.replace(/\s+/g, ""), "文件名去空格");
      add(stem.replace(/\s+/g, "_"), "文件名空格→下划线");
    }
  }
  for (const d of ["", "123456", "password", "1234", "0000", "admin", "flag", "root"]) add(d, "常见口令");
  return out;
}

async function extractBy7z(bytes, name, cands) {
  let lastErr = "";
  for (const c of cands) {
    try {
      const r = await call7z({ bytes, name: "input." + (sniffKind(bytes) || "bin"), argv: ["x", "%IN%", "-o%OUT%", "-y", "-bso0", "-bsp0", "-p" + c.pw], timeout: 240000 });
      const hit = r.hits && r.hits[0];
      if (!hit) continue;
      const out = (hit.out || []).filter((o) => o.buf);
      if (hit.code === 0 || out.some((o) => o.buf && o.buf.length > 0)) {
        if (out.length) return { ok: true, entries: out.map((o) => ({ path: o.path, buf: o.buf })), pwd: c.pw, src: c.src, engine: "7z" };
        // 解出 0 个文件（空包 / 全空文件）也可能成功；错误口令会是非 0 退出码
        if (hit.code === 0) return { ok: true, entries: [], pwd: c.pw, src: c.src, engine: "7z" };
      }
      lastErr = `退出码 ${hit.code}`;
    } catch (e) { lastErr = e.message; break; }
  }
  return { ok: false, err: lastErr || "所有候选口令均失败" };
}

async function extractZipCandidates(bytes, item, cands) {
  const z = parseZip(bytes);
  const files = z.entries.filter((e) => !/\/$/.test(e.name));
  const enc = files.filter((e) => e.encrypted);
  const hasAes = enc.some((e) => e.method === 99);
  if (hasAes) return null; // 交给 7z
  if (!enc.length) {
    const entries = [];
    for (const e of files) {
      const d = await zipEntryData(bytes, e, "");
      if (d) entries.push({ path: e.name, buf: d });
    }
    return { ok: true, entries, pwd: "", src: "无加密", engine: "js" };
  }
  // ZipCrypto：先用第一个加密条目筛口令，再解全部
  const probe = enc[0];
  for (const c of cands) {
    if (!c.pw) continue;
    const probeData = await zipEntryData(bytes, probe, c.pw);
    if (!probeData) continue;
    const entries = [];
    let bad = false;
    for (const e of files) {
      const d = await zipEntryData(bytes, e, e.encrypted ? c.pw : "");
      if (d == null) { bad = true; break; }
      entries.push({ path: e.name, buf: d });
    }
    if (!bad) return { ok: true, entries, pwd: c.pw, src: c.src, engine: "js" };
  }
  return { ok: false, err: `ZipCrypto 候选 ${cands.length} 个均未命中` };
}

register({
  id: "zip-nest",
  cat: "archive",
  name: "嵌套压缩包递归解压（ZIP / AES / RAR / 7z）",
  desc: "包里套包自动递归解开：ZIP（未加密 / ZipCrypto / WinZip AES）、RAR、RAR5、7z、gzip 一路向下，自动尝试「口令=文件名（去扩展名）」及常见候选；RAR/7z/AES 走内置 7-Zip 引擎，纯浏览器运行。",
  tags: ["zip", "rar", "7z", "aes", "递归", "脚本内置"],
  kind: "file",
  params: [
    { key: "pwds", label: "额外口令（每行一个）", type: "textarea", default: "" },
    { key: "filenamePwd", label: "自动猜「口令 = 文件名」", type: "bool", default: true },
    { key: "maxDepth", label: "最大嵌套层数", type: "number", default: 8 },
    { key: "maxFiles", label: "最多记录文件数", type: "number", default: 300 },
  ],
  runFile: async (bytes, p, ctx) => {
    const maxDepth = Math.max(1, Math.min(30, Number(p.maxDepth) || 8));
    const maxFiles = Math.max(10, Math.min(2000, Number(p.maxFiles) || 300));
    const userPwds = String(p.pwds || "").split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
    const useFilename = p.filenamePwd !== false;
    const rootName = (ctx && ctx.name) || "input";
    const queue = [{ bytes, name: rootName, path: rootName, depth: 0 }];
    const logs = [], outputs = [], failures = [];
    const flagMap = new Map();
    let archives = 0, layers = 0, truncated = false;
    const t0 = performance.now();

    while (queue.length) {
      const item = queue.shift();
      if (item.depth > maxDepth) { logs.push(`  ⏭ 超过最大层数 ${maxDepth}：${item.path}`); continue; }
      const kind = sniffKind(item.bytes);
      if (!ARCHIVE_KINDS.has(kind)) continue;
      archives++; layers = Math.max(layers, item.depth + 1);
      let res = null;
      try {
        if (kind === "zip") {
          const cands = nestCandidates(item, userPwds, useFilename);
          res = await extractZipCandidates(item.bytes, item, cands);
          if (res === null) res = await extractBy7z(item.bytes, item.name, cands);
        } else if (kind === "gzip") {
          try {
            const d = await gzipInflate(item.bytes);
            res = { ok: true, entries: [{ path: item.name.replace(/\.gz$/i, "") || "gunzip.bin", buf: d }], pwd: "", src: "gzip", engine: "js" };
          } catch (e) { res = { ok: false, err: "gzip 解压失败：" + e.message }; }
        } else {
          res = await extractBy7z(item.bytes, item.name, nestCandidates(item, userPwds, useFilename));
        }
      } catch (e) { res = { ok: false, err: e.message }; }
      if (!res || !res.ok) {
        failures.push(`${item.path}（${kind}，第 ${item.depth + 1} 层）：${res ? res.err : "未知错误"}`);
        logs.push(`  ✖ ${"  ".repeat(item.depth)}${item.path}（${kind}）未解开：${res ? res.err : "?"}`);
        continue;
      }
      const ent = res.entries || [];
      logs.push(`  ✔ ${"  ".repeat(item.depth)}${item.path}（${kind} / ${res.engine}）口令 ${JSON.stringify(res.pwd)}（${res.src}）→ ${ent.length} 项`);
      for (const o of ent) {
        if (!o.buf) continue;
        const childPath = `${item.name} → ${o.path}`;
        const childName = baseOf(o.path);
        if (isArchiveBytes(o.buf) && item.depth < maxDepth) {
          queue.push({ bytes: o.buf, name: childName, path: childPath, depth: item.depth + 1 });
        } else {
          if (outputs.length >= maxFiles) { truncated = true; continue; }
          outputs.push({ path: childPath, buf: o.buf, depth: item.depth + 1 });
          for (const f of findFlags(decodeAny(o.buf))) flagMap.set(f, (flagMap.get(f) || 0) + 1);
        }
      }
    }

    const ms = (performance.now() - t0).toFixed(0);
    const lines = [
      `嵌套压缩包递归解压：${rootName}　${fmtSize(bytes.length)}　${ms} ms`,
      `解开归档 ${archives} 个，最深 ${layers} 层，最终文件 ${outputs.length} 个${truncated ? "（超过记录上限，仅保留前段）" : ""}`,
    ];
    if (logs.length) {
      lines.push("", "解包轨迹：" + (logs.length > 40 ? "（前 30 条 + 后 5 条）" : ""), ...(logs.length > 40 ? [...logs.slice(0, 30), `  … 省略 ${logs.length - 35} 条`, ...logs.slice(-5)] : logs));
    }
    if (outputs.length) {
      lines.push("", `最终文件（最多列出 40 个）：`);
      const sorted = outputs.slice().sort((a, b) => naturalCmp(a.path, b.path));
      let prevShown = 0;
      for (const o of sorted.slice(0, 40)) {
        lines.push(`  · ${o.path}  ${fmtSize(o.buf.length)}`);
        if (prevShown < 8 && o.buf.length && printableRatio(o.buf.subarray(0, 1024)) > 0.82) {
          lines.push("      " + bytePreview(o.buf, 400).replace(/\n/g, "\n      "));
          prevShown++;
        }
      }
      if (sorted.length > 40) lines.push(`  … 还有 ${sorted.length - 40} 个文件`);
    }
    if (flagMap.size) lines.push("", "★ Flag：" + [...flagMap.keys()].join("  |  "));
    if (failures.length) lines.push("", "未解开：" + failures.slice(0, 10).join("；"));
    lines.push("", `提示：AES/RAR/7z 使用内置 7-Zip 引擎；口令候选优先用了手填口令，其次按文件名与本层/上层路径推断，最后试常见口令。`);
    const files = [];
    for (const o of outputs.slice().sort((a, b) => naturalCmp(a.path, b.path)).slice(0, 25)) {
      const texty = printableRatio(o.buf.subarray(0, 1024)) > 0.82;
      files.push({ name: baseOf(o.path) || "file.bin", mime: texty ? "text/plain;charset=utf-8" : "application/octet-stream", bytes: o.buf });
    }
    return { text: lines.join("\n"), files };
  },
});

/* ================= 5) 隐藏数据提取修复（zlib 偏移 / 全流扫描） ================= */

register({
  id: "zlib-offset-fix",
  cat: "filefmt",
  name: "隐藏数据提取修复（0x25 长度 + 0x2D zlib / 全流扫描）",
  desc: "针对「0x25 处 4 字节大端长度、0x2D 处起 zlib 流」的隐藏数据格式：按结构抠出并解压；同时全文件扫描 78 9C/DA/01/5E 与 gzip 流，逐个尝试解压，输出位置、大小与内容。",
  tags: ["zlib", "隐写", "脚本内置"],
  kind: "file",
  params: [
    { key: "preview", label: "解压内容预览字节", type: "number", default: 1200 },
  ],
  runFile: async (bytes, p) => {
    const prevN = Math.max(0, Math.min(8000, Number(p.preview) || 1200));
    const lines = [`隐藏数据提取修复：${fmtSize(bytes.length)}`];
    const found = [];
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    // 方法 1：0x25 长度 + 0x2D 数据
    lines.push("", "== 方法一：固定偏移（0x25 长度，0x2D 数据） ==");
    if (bytes.length > 0x2d) {
      const len = dv.getUint32(0x25, false);
      lines.push(`0x25 处长度 = ${len}（0x${len.toString(16)}）`);
      if (len > 0 && 0x2d + len <= bytes.length) {
        const raw = bytes.subarray(0x2d, 0x2d + len);
        try {
          const out = await inflateZlib(raw);
          lines.push(`✔ zlib 解压成功：${len} 字节 → ${fmtSize(out.length)}`);
          lines.push("", bytePreview(out, prevN));
          found.push({ label: "0x2D 固定偏移", out });
        } catch (e) {
          lines.push(`✖ 0x2D 处数据解压失败：${e.message}（可能不是 zlib，或长度字段不符）`);
        }
      } else lines.push("长度越界，跳过固定偏移法。");
    } else lines.push("文件不足 0x2D 字节。");

    // 方法 2：全文件 zlib / gzip 流扫描
    lines.push("", "== 方法二：全文件扫描 zlib / gzip 流 ==");
    const sigs = [[0x78, 0x9c], [0x78, 0xda], [0x78, 0x01], [0x78, 0x5e], [0x1f, 0x8b]];
    const hits = [];
    for (let i = 0; i + 6 <= bytes.length; i++) {
      let isSig = false;
      for (const s of sigs) if (bytes[i] === s[0] && bytes[i + 1] === s[1]) { isSig = true; break; }
      if (!isSig) continue;
      hits.push(i);
      if (hits.length >= 400) break;
      i += 1;
    }
    lines.push(`发现候选流头 ${hits.length} 处${hits.length >= 400 ? "（已截断到 400）" : ""}${hits.length ? "：" + hits.slice(0, 16).map((x) => "0x" + x.toString(16)).join("、") + (hits.length > 16 ? " …" : "") : ""}`);
    let okTests = 0, tried = 0;
    for (const pos of hits) {
      if (tried >= 120) { lines.push("（尝试次数已达 120，停止逐个解压；位置列表见上）"); break; }
      tried++;
      const slice = bytes.subarray(pos);
      let out = null;
      const tryInflate = async (buf) => bytes[pos] === 0x1f && bytes[pos + 1] === 0x8b ? gzipInflate(buf) : inflateZlib(buf);
      try { out = await tryInflate(slice); } catch {
        // 流后面常跟填充/其它数据：最多回退 64 字节尾再试（DecompressionStream 不容忍尾随字节）
        for (let trim = 1; trim <= Math.min(64, slice.length - 2); trim++) {
          try { out = await tryInflate(slice.subarray(0, slice.length - trim)); break; } catch { /* next */ }
        }
      }
      try {
        if (out && out.length) {
          okTests++;
          lines.push("", `✔ 位置 0x${pos.toString(16)}（${bytes[pos] === 0x1f ? "gzip" : "zlib"}）解压成功 → ${fmtSize(out.length)}`);
          lines.push(bytePreview(out, prevN));
          found.push({ label: "0x" + pos.toString(16), out });
          if (okTests >= 6) { lines.push("（已输出前 6 个成功解压的流）"); break; }
        }
      } catch { /* 不是有效流起点 */ }
    }
    if (!okTests && hits.length) lines.push("候选位置均未能独立解压（可能被截断或需要从更早位置开始）。");

    let flags = new Set();
    for (const f of found) for (const x of findFlags(decodeAny(f.out))) flags.add(x);
    if (flags.size) lines.push("", "★ Flag：" + [...flags].join("  |  "));
    const files = found.slice(0, 10).map((f, i) => ({ name: `zlib解出_${i + 1}_${f.label.replace(/[^\w]+/g, "_")}.bin`, mime: "application/octet-stream", bytes: f.out }));
    return { text: lines.join("\n"), files };
  },
});

/* ================= 6) 同质文件归档分析（499 个同名 txt / 音符题 RAR） ================= */

function zipDosToTs(modTime, modDate) {
  const y = ((modDate >> 9) & 0x7f) + 1980, mo = (modDate >> 5) & 0x0f, d = modDate & 0x1f;
  const hh = (modTime >> 11) & 0x1f, mm = (modTime >> 5) & 0x3f, ss = (modTime & 0x1f) * 2;
  return Math.floor(new Date(y, Math.max(0, mo - 1), Math.max(1, d), hh, mm, ss).getTime() / 1000);
}

function bytesToAsciiIfPrintable(arr) {
  if (!arr.length) return "";
  let s = "";
  for (const b of arr) { if (b < 9 || (b > 13 && b < 32) || b > 126) return ""; s += String.fromCharCode(b); }
  return s;
}

register({
  id: "archive-notes",
  cat: "archive",
  name: "同质文件归档分析（499 个同名 txt / 音符题）",
  desc: "针对压缩包里塞几百个同名/同大小 txt 的题：统计条目数、MD5 去重、是否内容全同、样本内容与长度；再按文件名自然序/字典序尝试首字节 ASCII、比特流、逐位置字节列、文件名数字序列、ZIP 时间戳等隐藏信息，并抽 flag。",
  tags: ["rar", "zip", "分析", "脚本内置"],
  kind: "file",
  params: [
    { key: "pwd", label: "归档口令（RAR/7z 加密时）", type: "text", default: "" },
    { key: "pattern", label: "只分析匹配文件（空 = 所有 .txt，没有则全部）", type: "text", default: ".txt" },
  ],
  runFile: async (bytes, p, ctx) => {
    const name = (ctx && ctx.name) || "input";
    const kind = sniffKind(bytes);
    let entries = [];
    let engine = "";
    if (kind === "zip") {
      const z = parseZip(bytes);
      for (const e of z.entries) {
        if (/\/$/.test(e.name)) continue;
        const d = await zipEntryData(bytes, e, String(p.pwd || ""));
        entries.push({ name: e.name, data: d || new Uint8Array(0), enc: !d, key: `${zipDosToTs(e.modTime, e.modDate)}` });
      }
      engine = "纯 JS ZIP";
    } else if (kind === "rar" || kind === "7z") {
      const cands = [{ pw: String(p.pwd || ""), src: "手填" }, { pw: stemOf(name), src: "文件名" }];
      const res = await extractBy7z(bytes, name, cands);
      if (!res.ok) return { text: `解包失败：${res.err}（可填口令 pwd 后重试）` };
      entries = (res.entries || []).map((o) => ({ name: o.path, data: o.buf, enc: false, key: "" }));
      engine = `内置 7-Zip（口令 ${JSON.stringify(res.pwd)}）`;
    } else return { text: `不是 ZIP / RAR / 7z（识别为 ${kind}）。` };

    let files = entries.filter((x) => !x.enc);
    const pat = String(p.pattern || "").trim();
    if (pat) {
      const rx = new RegExp(pat.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/^\\\./, "\\.") + "$", "i");
      const sel = files.filter((x) => rx.test(x.name));
      if (sel.length) files = sel;
    }
    if (!files.length) return { text: `归档里没有可分析的文件（共 ${entries.length} 项，加密/失败 ${entries.filter((x) => x.enc).length} 项）。` };

    const lines = [`同质文件归档分析：${name}　${fmtSize(bytes.length)}　${kind} / ${engine}`, `归档条目 ${entries.length}，参与分析 ${files.length} 个`];
    // 1) 哈希分组
    const groups = new Map();
    for (const x of files) {
      const h = hexOf(md5(x.data));
      if (!groups.has(h)) groups.set(h, []);
      groups.get(h).push(x.name);
    }
    lines.push(`内容去重：${groups.size} 种不同内容` + ([...groups.values()].length <= 6 ? "（" + [...groups.values()].map((v) => v.length + " 个相同").join(" / ") + "）" : ""));
    const sample = files[0];
    lines.push(`样本 ${baseOf(sample.name)}：${sample.data.length} 字节　hex ${hexOf(sample.data.subarray(0, 48))}${sample.data.length > 48 ? "…" : ""}`);
    lines.push("样本内容：" + JSON.stringify(decodeAny(sample.data.subarray(0, 300))));
    if (groups.size === 1) lines.push("★ 所有文件内容完全相同：重点看文件名、顺序与时间戳。");

    const nat = files.slice().sort((a, b) => naturalCmp(a.name, b.name));
    const lex = files.slice().sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const flagSet = new Set();
    for (const x of files) { for (const f of findFlags(x.name)) flagSet.add(f); for (const f of findFlags(decodeAny(x.data))) flagSet.add(f); }

    // 2) 首字节 / 单字节内容 → ASCII、比特流
    const analyzeSeq = (label, arr) => {
      const firsts = arr.map((x) => (x.data.length ? x.data[0] : 0));
      const ascii = bytesToAsciiIfPrintable(firsts);
      if (ascii && ascii.length >= 4) {
        lines.push("", `【${label}】首字节 ASCII：${ascii}`);
        for (const f of findFlags(ascii)) flagSet.add(f);
      }
      if (firsts.every((v) => v === 0 || v === 1) || (sample.data.length === 1 && firsts.every((v) => v <= 127))) {
        const bits = firsts.map((v) => (v ? "1" : "0")).join("");
        const bytes = new Uint8Array(Math.floor(bits.length / 8));
        for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
        const t = bytesToAsciiIfPrintable([...bytes].filter((b) => b >= 9 && b <= 126));
        lines.push(`【${label}】比特流 ${bits.length} 位（前 80 位：${bits.slice(0, 80)}）→ ${JSON.stringify(decodeAny(bytes.subarray(0, 120)))}`);
        if (t) lines.push(`    可打印：${t}`);
        for (const f of findFlags(decodeAny(bytes))) flagSet.add(f);
      }
    };
    analyzeSeq("自然序", nat);
    analyzeSeq("字典序", lex);

    // 3) 逐位置字节列
    const minLen = Math.min(...files.slice(0, 400).map((x) => x.data.length));
    if (minLen > 1) {
      lines.push("", `逐位置字节列（前 ${Math.min(4, minLen)} 列）：`);
      for (let pos = 0; pos < Math.min(4, minLen); pos++) {
        const col = nat.map((x) => x.data[pos]);
        const asc = bytesToAsciiIfPrintable(col);
        const colHex = hexOf(new Uint8Array(col.slice(0, 32)));
        lines.push(`  位置 ${pos}：${asc ? "ASCII " + JSON.stringify(asc) : "hex " + colHex + (col.length > 32 ? "…" : "")}`);
        if (asc) for (const f of findFlags(asc)) flagSet.add(f);
      }
    }

    // 4) 文件名
    const firstNames = nat.slice(0, 8).map((x) => baseOf(x.name));
    lines.push("", `文件名（自然序前 8 个）：${firstNames.join("、")}`);
    const nums = [];
    for (const x of nat) for (const m of baseOf(x.name).matchAll(/\d+/g)) nums.push(m[0]);
    if (nums.length) lines.push(`文件名中的数字（${nums.length} 个）：${nums.slice(0, 24).join(",")}${nums.length > 24 ? "…" : ""}`);

    // 5) 时间戳（ZIP 条目）
    const stamps = nat.map((x) => x.key).filter(Boolean);
    if (stamps.length && new Set(stamps).size > 1) {
      lines.push("", `ZIP 时间戳（前 12 个，unix 秒）：${stamps.slice(0, 12).join(", ")}`);
      lines.push("提示：若时间戳个位规律异常，可把时间戳列表喂给「图片时间戳转 ASCII」操作。");
    }
    if (flagSet.size) lines.push("", "★ Flag：" + [...flagSet].join("  |  "));
    lines.push("", "结论：同质文件题优先看 ①文件名排序 / 数字 ②内容首字节比特流 ③逐位置字节列 ④时间戳；若都无信息，检查是否需按特定顺序（哈希序 / 大小序）拼接。");
    return { text: lines.join("\n") };
  },
});

/* ================= 7) 批量二维码识别（ZIP 内多图） ================= */

register({
  id: "qr-batch",
  cat: "qr",
  name: "批量二维码识别（ZIP 多图按序拼结果）",
  desc: "把装有一批编号图片（000.png ~ 624.png）的 ZIP 拖进来，按文件名自然顺序逐张用内置 zxing 解码，逐条列出并自动拼接成完整文本 / flag；也支持单张图片。",
  tags: ["qr", "批量", "脚本内置"],
  kind: "file",
  params: [
    { key: "max", label: "最多处理图片数", type: "number", default: 700 },
    { key: "sep", label: "拼接分隔符", type: "text", default: "" },
  ],
  runFile: async (bytes, p, ctx) => {
    const maxN = Math.max(1, Math.min(2000, Number(p.max) || 700));
    const sep = String(p.sep || "");
    const kind = sniffKind(bytes);
    let imgs = [];
    if (kind === "zip") {
      const z = parseZip(bytes);
      const list = z.entries.filter((e) => !/\/$/.test(e.name) && /\.(png|jpe?g|gif|bmp|webp)$/i.test(e.name));
      list.sort((a, b) => naturalCmp(a.name, b.name));
      for (const e of list.slice(0, maxN)) {
        const d = await zipEntryData(bytes, e, "");
        if (d) imgs.push({ name: e.name, data: d });
      }
    } else {
      imgs = [{ name: (ctx && ctx.name) || "image.png", data: bytes }];
    }
    if (!imgs.length) return { text: "没有可解码的图片（ZIP 里未找到 png/jpg/gif/bmp/webp，或条目被加密）。" };
    const zx = await getZxing();
    const lines = [`批量二维码识别：${imgs.length} 张图片`], texts = [];
    let ok = 0, fail = 0;
    for (const im of imgs) {
      const mime = /\.jpe?g$/i.test(im.name) ? "image/jpeg" : /\.gif$/i.test(im.name) ? "image/gif" : /\.bmp$/i.test(im.name) ? "image/bmp" : /\.webp$/i.test(im.name) ? "image/webp" : "image/png";
      try {
        const file = new File([im.data], baseOf(im.name), { type: mime });
        const res = await zx.readBarcodesFromImageFile(file, { formats: ["AllReadable"], tryHarder: true, tryRotate: true, tryInvert: true, maxNumberOfSymbols: 8 });
        if (res && res.length) {
          const t = res.map((r) => r.text).join("");
          texts.push(t); ok++;
          lines.push(`  ✔ ${baseOf(im.name)} [${res[0].format || "?"}] ${t.length > 200 ? t.slice(0, 200) + "…" : t}`);
        } else { fail++; lines.push(`  · ${baseOf(im.name)} 未识别到码`); }
      } catch (e) { fail++; lines.push(`  ✖ ${baseOf(im.name)} 解码出错：${e.message}`); }
    }
    const joined = texts.join(sep);
    lines.push("", `成功 ${ok} 张 / 失败 ${fail} 张`);
    if (joined) {
      lines.push("", `拼接结果（${joined.length} 字符）：`, joined.length > 6000 ? joined.slice(0, 6000) + "…" : joined);
      const flags = findFlags(joined);
      if (flags.length) lines.push("", "★ Flag：" + flags.join("  |  "));
    }
    return { text: lines.join("\n") };
  },
});

/* ================= 8) 按键精灵鼠标录制脚本 → 点阵 PNG ================= */

function zlibStore(data) {
  const parts = [];
  let off = 0;
  if (!data.length) {
    parts.push(new Uint8Array([1, 0, 0, 0xff, 0xff]));
  }
  while (off < data.length) {
    const len = Math.min(65535, data.length - off);
    const last = off + len >= data.length;
    const hdr = new Uint8Array(5);
    hdr[0] = last ? 1 : 0;
    const dv = new DataView(hdr.buffer);
    dv.setUint16(1, len, true);
    dv.setUint16(3, (~len) & 0xffff, true);
    parts.push(hdr, data.subarray(off, off + len));
    off += len;
  }
  const ad = new Uint8Array(4);
  new DataView(ad.buffer).setUint32(0, adler32(data), false);
  return concatBytes(new Uint8Array([0x78, 0x01]), ...parts, ad);
}
function pngChunk(tag, data) {
  const len = new Uint8Array(4); new DataView(len.buffer).setUint32(0, data.length, false);
  const body = concatBytes(strBytes(tag), data);
  const crc = new Uint8Array(4); new DataView(crc.buffer).setUint32(0, crc32(body), false);
  return concatBytes(len, body, crc);
}
function encodePngRgb(rgb, w, h) {
  const stride = w * 3;
  const raw = new Uint8Array(h * (1 + stride));
  for (let y = 0; y < h; y++) {
    raw[y * (1 + stride)] = 0;
    raw.set(rgb.subarray(y * stride, (y + 1) * stride), y * (1 + stride) + 1);
  }
  const ihdr = new Uint8Array(13);
  const dv = new DataView(ihdr.buffer);
  dv.setUint32(0, w, false); dv.setUint32(4, h, false);
  ihdr[8] = 8; ihdr[9] = 2; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  return concatBytes(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk("IHDR", ihdr), pngChunk("IDAT", zlibStore(raw)), pngChunk("IEND", new Uint8Array(0)));
}

function mouseTokenize(text) {
  let t = String(text).replace(/\r/g, " ").replace(/\n/g, " ").replace(/\|/g, " ");
  t = t.replace(/MoveTo/g, "|M").replace(/LeftDown/g, "|D").replace(/LeftUp/g, "|U");
  for (const kw of ["RightDown", "RightUp", "KeyDown", "KeyUp", "KeyPress", "Delay"]) t = t.replace(new RegExp(kw, "g"), "|");
  const isInt = (s) => /^[+-]?\d+$/.test(String(s).trim());
  const PX = [0], PY = [0], S0 = [0], SL = [0], ST = [0];
  let NP = 0, NS = 0, run = 0;
  for (const seg of t.split("|")) {
    const s = seg.trim();
    if (!s) continue;
    const head = s[0];
    if (head === "M") {
      const b = s.slice(1).split(",");
      if (b.length >= 2 && isInt(b[0]) && isInt(b[1])) {
        NP++; PX.push(parseInt(b[0], 10)); PY.push(parseInt(b[1], 10));
        if (run > 0) SL[run]++;
      }
    } else if (head === "D") {
      if (NP > 0) { NS++; S0.push(NP); SL.push(1); ST.push(0); run = NS; }
    } else if (head === "U") run = 0;
  }
  for (let s = 1; s <= NS; s++) {
    const i = S0[s];
    if (SL[s] === 5 && i + 4 < PX.length && PX[i] === PX[i + 4] && PY[i] === PY[i + 4]
      && PX[i + 1] === PX[i] + 5 && PY[i + 1] === PY[i]
      && PX[i + 2] === PX[i] + 5 && PY[i + 2] === PY[i] + 5
      && PX[i + 3] === PX[i] && PY[i + 3] === PY[i] + 5) ST[s] = 1;
  }
  return { PX, PY, S0, SL, ST, NP, NS };
}
function mouseMirrorHint(m) {
  const { PX, PY, S0, SL, ST, NS } = m;
  if (!(ST[NS] === 0 && SL[NS] >= 3 && SL[NS] % 2 === 1)) return null;
  const k = SL[NS];
  for (let i0 = 1; i0 <= NS - k; i0++) {
    let ok = true;
    for (let j = 0; j < k; j++) {
      if (!(ST[i0 + j] === 1 && PY[S0[i0 + j]] === PY[S0[NS] + j])) { ok = false; break; }
    }
    if (!ok) continue;
    const base = PX[S0[i0]] + PX[S0[NS]];
    let ok2 = true;
    for (let j = 0; j < k; j++) if (PX[S0[i0 + j]] + PX[S0[NS] + j] !== base) { ok2 = false; break; }
    if (ok2) return { i0, i1: i0 + k - 1, k };
  }
  return null;
}
function mouseAscii(m, upto) {
  if (upto < 1) return "";
  const { PX, PY, S0, SL, ST } = m;
  const xs = PX.slice(1), ys = PY.slice(1);
  const xmin = Math.min(...xs), ymin = Math.min(...ys);
  const cells = new Set();
  for (let s = 1; s <= upto; s++) {
    const idx = ST[s] === 1 ? [S0[s]] : Array.from({ length: SL[s] }, (_, j) => S0[s] + j);
    for (const i of idx) {
      const r = Math.round((PY[i] - ymin) / 6), c = Math.round((PX[i] - xmin) / 6);
      cells.add(r + "," + c);
    }
  }
  let rmax = 0, cmax = 0;
  for (const k of cells) { const [r, c] = k.split(",").map(Number); if (r > rmax) rmax = r; if (c > cmax) cmax = c; }
  if (rmax > 160 || cmax > 240) return `（点阵 ${rmax + 1}×${cmax + 1} 过大，略；看导出的 PNG）`;
  const rows = [];
  for (let r = 0; r <= rmax; r++) {
    let line = "";
    for (let c = 0; c <= cmax; c++) line += cells.has(r + "," + c) ? "#" : ".";
    rows.push(line);
  }
  return rows.join("\n");
}
function mouseRenderPng(m, upto, solid, reqScale) {
  if (upto < 1) return null;
  const { PX, PY, S0, SL, ST } = m;
  let xmin = Infinity, ymin = Infinity, xmax = -Infinity, ymax = -Infinity;
  for (let s = 1; s <= upto; s++) {
    for (let j = 0; j < SL[s]; j++) {
      const i = S0[s] + j;
      if (PX[i] < xmin) xmin = PX[i]; if (PX[i] > xmax) xmax = PX[i];
      if (PY[i] < ymin) ymin = PY[i]; if (PY[i] > ymax) ymax = PY[i];
    }
  }
  const margin = 10;
  const x0 = xmin - margin, y0 = ymin - margin;
  const w = xmax + 10 + margin - x0, h = ymax + 10 + margin - y0;
  if (w <= 0 || h <= 0) return null;
  const MAXPIX = 6e6;
  const scale = Math.max(1, Math.min(reqScale, Math.floor(Math.sqrt(MAXPIX / (w * h)))));
  const bw = w * scale, bh = h * scale;
  const rgb = new Uint8Array(bw * bh * 3).fill(255);
  const dot = (x, y) => {
    x = Math.round(x); y = Math.round(y);
    if (x < 0 || x >= bw || y < 0 || y >= bh) return;
    const o = (y * bw + x) * 3; rgb[o] = rgb[o + 1] = rgb[o + 2] = 0;
  };
  const line = (xa, ya, xb, yb) => {
    const n = Math.max(Math.abs(xb - xa), Math.abs(yb - ya), 1);
    for (let i = 0; i <= n; i++) dot(xa + (xb - xa) * i / n, ya + (yb - ya) * i / n);
  };
  for (let s = 1; s <= upto; s++) {
    if (ST[s] === 1) {
      const bx = (PX[S0[s]] - x0) * scale, by = (PY[S0[s]] - y0) * scale;
      for (let yy = 0; yy < 5 * scale; yy++) for (let xx = 0; xx < 5 * scale; xx++) {
        if (solid || xx === 0 || yy === 0 || xx === 5 * scale - 1 || yy === 5 * scale - 1) dot(bx + xx, by + yy);
      }
    } else {
      for (let j = 0; j < SL[s] - 1; j++) {
        const i1 = S0[s] + j, i2 = i1 + 1;
        line((PX[i1] - x0) * scale, (PY[i1] - y0) * scale, (PX[i2] - x0) * scale, (PY[i2] - y0) * scale);
      }
    }
  }
  return { png: encodePngRgb(rgb, bw, bh), bw, bh, scale };
}

register({
  id: "mouse-script",
  cat: "imgstego",
  name: "鼠标录制脚本 → 点阵 PNG（按键精灵）",
  desc: "解析按键精灵鼠标录制脚本（MoveTo / LeftDown / LeftUp / Delay…，UTF-8 或 GBK），把每一笔还原成 5×5 方块或折线：自动检测「末笔是前面一串方块的镜像 → 右花括号 }」题眼，直接输出保留末笔 / 执行撤销两版 PNG、#/. 点阵文本。",
  tags: ["鼠标", "按键精灵", "点阵", "脚本内置"],
  kind: "file",
  params: [
    { key: "scale", label: "放大倍数", type: "number", default: 8 },
    { key: "outline", label: "方块画空心", type: "bool", default: false },
  ],
  runFile: async (bytes, p, ctx) => {
    const name = (ctx && ctx.name) || "script.txt";
    let text = "";
    for (const enc of ["utf-8", "gbk", "latin1"]) {
      try { text = new TextDecoder(enc, { fatal: true }).decode(bytes); break; } catch { /* next */ }
    }
    if (!text) text = bytesStrLossy(bytes);
    if (!/MoveTo/i.test(text)) return { text: "文件里没有 MoveTo，可能不是按键精灵鼠标录制脚本。" };
    const m = mouseTokenize(text);
    if (m.NS === 0) return { text: "没有解析到任何 LeftDown/LeftUp 笔迹。" };
    const nsq = m.ST.slice(1).reduce((a, b) => a + b, 0);
    const hint = mouseMirrorHint(m);
    const scale = Math.max(1, Math.min(32, Number(p.scale) || 8));
    const solid = !p.outline;
    const lines = [
      `鼠标录制脚本还原：${name}`,
      `解析：${m.NP} 个点 / ${m.NS} 笔（5×5 方块 ${nsq} 个，折线 ${m.NS - nsq} 条）`,
    ];
    if (hint) {
      lines.push(`★ 题眼：最后一笔是第 ${hint.i0}~${hint.i1} 笔（${hint.k} 个连续方块）的逐点镜像 —— 它不是废笔，是【右花括号 }】；脚本末尾的 Ctrl+Z 会吃掉答案收尾，别执行。`);
    } else lines.push("末笔：没发现镜像关系。");
    const files = [];
    const base = stemOf(name) || "mouse";
    const full = mouseRenderPng(m, m.NS, solid, scale);
    if (full) files.push({ name: `${base}_完整图.png`, mime: "image/png", bytes: full.png });
    if (m.NS > 1) {
      const drop = mouseRenderPng(m, m.NS - 1, solid, scale);
      if (drop) files.push({ name: `${base}_按脚本原样.png`, mime: "image/png", bytes: drop.png });
    }
    if (full) lines.push(`输出完整图 ${full.bw}×${full.bh}（放大 ${full.scale}×）`, "", "== 点阵：保留末笔 ==", mouseAscii(m, m.NS));
    if (m.NS > 1) lines.push("", "== 点阵：按脚本原样（丢了末笔） ==", mouseAscii(m, m.NS - 1));
    return { text: lines.join("\n"), files };
  },
});

/* ================= 9) 图片时间戳转 ASCII ================= */

function imgtimeDecode(stamps) {
  let out = "", acc = "";
  const series = [];
  for (const raw of stamps) {
    const s = String(raw);
    acc = "";
    let piece = "";
    for (let i = 0; i < s.length; i++) {
      acc += s[i];
      if (parseInt(acc, 10) > 127) {
        acc = acc.slice(0, acc.length - 1);
        if (acc) piece += String.fromCharCode(parseInt(acc, 10));
        acc = s[i];
      } else if (i === s.length - 1) {
        piece += String.fromCharCode(parseInt(acc, 10));
      }
    }
    out += piece;
    series.push(piece);
  }
  return { text: out, series };
}

register({
  id: "imgtime-ascii",
  cat: "filefmt",
  name: "图片时间戳转 ASCII（ZIP 多图 / 时间戳列表）",
  desc: "题目给一批图片、按修改时间戳（unix 秒）编码字符：自动读取 ZIP 内每张图的扩展时间戳（UT 0x5455 / 回退 DOS 时间），或直接粘贴/拖入时间戳列表，按「累加到 >127 就吐出一个字符」的规则还原 ASCII 与 flag。",
  tags: ["时间戳", "ascii", "脚本内置"],
  kind: "file",
  params: [],
  runFile: async (bytes, p, ctx) => {
    const name = (ctx && ctx.name) || "input";
    const kind = sniffKind(bytes);
    const lines = [`图片时间戳转 ASCII：${name}`];
    let stamps = [];
    let source = "";
    if (kind === "zip") {
      const z = parseZip(bytes);
      const entries = z.entries.filter((e) => !/\/$/.test(e.name));
      const imgs = entries.filter((e) => /\.(png|jpe?g|gif|bmp|webp)$/i.test(e.name));
      const use = (imgs.length ? imgs : entries).slice().sort((a, b) => naturalCmp(a.name, b.name));
      let utCount = 0;
      for (const e of use) {
        // 解析 extra 找 UT(0x5455) 精确 mtime
        let ts = null;
        const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        let off = e.cdPtr + 46 + new TextEncoder().encode(e.name).length + dv.getUint16(e.cdPtr + 30, true);
        const extraLen = dv.getUint16(e.cdPtr + 30, true);
        const end = off + extraLen;
        while (off + 4 <= end && off + 4 <= bytes.length) {
          const id = dv.getUint16(off, true), sz = dv.getUint16(off + 2, true);
          off += 4;
          if (id === 0x5455 && sz >= 5 && (bytes[off] & 1)) { ts = dv.getUint32(off + 1, true); utCount++; }
          off += sz;
        }
        if (ts == null) ts = zipDosToTs(e.modTime, e.modDate);
        stamps.push(ts);
        if (stamps.length >= 2000) break;
      }
      source = `${use.length} 个条目（UT 精确时间 ${utCount} 个${utCount < use.length ? "，其余用 DOS 时间——秒数只有偶数，可能解码不全" : ""}）`;
      lines.push(`ZIP 时间戳来源：${source}`);
    } else {
      const text = decodeAny(bytes);
      const cand = [];
      for (const line of text.split(/\r?\n/)) {
        const t = line.trim();
        if (!t) continue;
        const pure = t.match(/^\d{2,500}$/);
        if (pure) { cand.push(pure[0]); continue; }
        const m = t.match(/\b(\d{8,13})\b/);
        if (m) { let v = Number(m[1]); if (v > 1e12) v = Math.floor(v / 1000); cand.push(String(v)); continue; }
        const iso = t.match(/\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}/);
        if (iso) { const ms = Date.parse(iso[0].replace(" ", "T")); if (!Number.isNaN(ms)) cand.push(String(Math.floor(ms / 1000))); }
      }
      if (!cand.length) {
        const nums = text.match(/\d{8,13}/g) || [];
        for (const n of nums) cand.push(String(Number(n)));
      }
      stamps = cand;
      source = "文本时间戳解析";
      lines.push(`从文本解析到 ${stamps.length} 个时间戳`);
    }
    if (!stamps.length) { lines.push("没有可用时间戳：ZIP 里没有图片/文件，或文本里没有 9~13 位数字。"); return { text: lines.join("\n") }; }
    const res = imgtimeDecode(stamps);
    lines.push(`时间戳（前 16 个）：${stamps.slice(0, 16).join(", ")}${stamps.length > 16 ? " …" : ""}`);
    lines.push("", "每个时间戳解出的字符：", res.series.slice(0, 60).map((c, i) => `${i + 1}:${JSON.stringify(c)}`).join("  "));
    lines.push("", `解码结果（${res.text.length} 字符）：`, res.text);
    const flags = findFlags(res.text);
    if (flags.length) lines.push("", "★ Flag：" + flags.join("  |  "));
    else if (!/[flagctf]{3}/i.test(res.text)) lines.push("", "提示：结果不像明文时，确认时间戳单位（秒）与顺序（按文件名自然序）；ZIP 若无 UT 扩展时间，秒数只剩偶数位，需用文件系统真实 mtime 列表。");
    return { text: lines.join("\n") };
  },
});

/* ================= 10) .eml 钓鱼邮件研判 ================= */

function qpDecode(s) {
  const bytes = [];
  const str = String(s).replace(/=\r?\n/g, "");
  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    if (c === "=" && i + 2 < str.length && /^[0-9a-fA-F]{2}$/.test(str.slice(i + 1, i + 3))) {
      bytes.push(parseInt(str.slice(i + 1, i + 3), 16)); i += 2;
    } else bytes.push(str.charCodeAt(i) & 0xff);
  }
  return new Uint8Array(bytes);
}
function decodeRfc2047(s) {
  return String(s || "").replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (m0, cs, enc, data) => {
    try {
      const bytes = /^b$/i.test(enc) ? bytesFromBase64(data) : qpDecode(data.replace(/_/g, " "));
      return bytes ? new TextDecoder(cs || "utf-8", { fatal: false }).decode(bytes) : m0;
    } catch { return m0; }
  });
}
function parseMailHeaders(text) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const h = {};
  let cur = null, i = 0;
  for (; i < lines.length; i++) {
    if (lines[i] === "") { i++; break; }
    if (/^[ \t]/.test(lines[i]) && cur) { h[cur][h[cur].length - 1] += " " + lines[i].trim(); continue; }
    const idx = lines[i].indexOf(":");
    if (idx < 0) continue;
    cur = lines[i].slice(0, idx).trim().toLowerCase();
    (h[cur] = h[cur] || []).push(lines[i].slice(idx + 1).trim());
  }
  return { h, body: lines.slice(i).join("\n") };
}
function decodeMailPart(body, cte, charset) {
  const enc = String(cte || "").toLowerCase().trim();
  let bytes;
  if (enc === "base64") bytes = bytesFromBase64(body.replace(/[^A-Za-z0-9+/=]/g, "")) || new Uint8Array(0);
  else if (enc === "quoted-printable") bytes = qpDecode(body);
  else bytes = Uint8Array.from(body, (c) => c.charCodeAt(0) & 0xff);
  try { return new TextDecoder(charset || "utf-8", { fatal: false }).decode(bytes); }
  catch { return bytesStrLossy(bytes); }
}
function parseMailAddress(v) {
  const s = decodeRfc2047(String(v || "")).trim();
  const m = s.match(/^\s*"?([^"<]*?)"?\s*<([^>]+)>\s*$/);
  if (m) return { name: m[1].trim(), addr: m[2].trim().toLowerCase(), domain: (m[2].split("@")[1] || "").toLowerCase() };
  const addr = (s.match(/[^\s<>@]+@[^\s<>@]+/) || [s])[0].toLowerCase();
  return { name: "", addr, domain: (addr.split("@")[1] || "").toLowerCase() };
}

register({
  id: "eml-analyze",
  cat: "analyze",
  name: "钓鱼邮件研判（.eml 认证 / 伪造 / URL / 附件）",
  desc: "解析 .eml 原始邮件：收发件人与 Return-Path/Reply-To 是否矛盾、SPF/DKIM/DMARC 认证结果、Received 链路、正文与 HTML 中的 URL/域名/IP、附件名与危险扩展名、社工话术关键词，综合给出高/中/低风险结论与处置建议。",
  tags: ["eml", "邮件", "钓鱼", "脚本内置"],
  kind: "file",
  params: [],
  runFile: async (bytes, p, ctx) => {
    const raw = new TextDecoder("latin1").decode(bytes);
    const { h, body } = parseMailHeaders(raw);
    const from = parseMailAddress((h.from || [""])[0]);
    const replyTo = parseMailAddress((h["reply-to"] || [""])[0]);
    const retPath = parseMailAddress((h["return-path"] || [""])[0]);
    const to = parseMailAddress((h.to || [""])[0]);
    const subject = decodeRfc2047((h.subject || [""])[0]);
    const date = (h.date || [""])[0];
    const msgId = (h["message-id"] || [""])[0];
    const mailer = (h["x-mailer"] || h["user-agent"] || [""])[0];
    const authLine = [...(h["authentication-results"] || []), ...(h["arc-authentication-results"] || []), ...(h["received-spf"] || [])].join(" ; ");
    const spf = (authLine.match(/\bspf=(\w+)/i) || [])[1] || "";
    const dkim = (authLine.match(/\bdkim=(\w+)/i) || [])[1] || "";
    const dmarc = (authLine.match(/\bdmarc=(\w+)/i) || [])[1] || "";

    // 解析正文 / 附件
    const ct = (h["content-type"] || [""])[0];
    const boundary = (ct.match(/boundary="?([^";]+)"?/i) || [])[1] || "";
    const parts = [];
    const pushPart = (ph, pbody) => {
      const pct = (ph["content-type"] || ["text/plain"])[0];
      const pcharset = (pct.match(/charset="?([^";\s]+)/i) || [])[1] || "utf-8";
      const disp = (ph["content-disposition"] || [""])[0];
      const fnameRaw = (disp.match(/filename\*?=(?:UTF-8''|"?)([^";\r\n]+)/i) || [])[1] || (pct.match(/\bname="?([^";]+)"?/i) || [])[1] || "";
      const fname = decodeRfc2047(fnameRaw.replace(/"/g, "").trim());
      const cte = (ph["content-transfer-encoding"] || [""])[0];
      const isAttach = /attachment/i.test(disp) || !!fname;
      const content = decodeMailPart(pbody, cte, pcharset);
      parts.push({ ct: pct.split(";")[0].trim().toLowerCase(), charset: pcharset, isAttach, fname, content, cte });
    };
    if (boundary && body.includes(boundary)) {
      const segs = body.split("--" + boundary);
      for (let s of segs) {
        if (s.startsWith("--")) break;
        s = s.replace(/^\r?\n/, "");
        const pp = parseMailHeaders(s);
        pushPart(pp.h, pp.body);
      }
    } else pushPart(h, body);

    const textBodies = parts.filter((x) => !x.isAttach && (x.ct.startsWith("text/") || !x.ct)).map((x) => x.content);
    const htmlBodies = parts.filter((x) => !x.isAttach && x.ct === "text/html").map((x) => x.content);
    const fullText = textBodies.join("\n") + "\n" + htmlBodies.map((x) => x.replace(/<[^>]+>/g, " ")).join("\n");
    const attachments = parts.filter((x) => x.isAttach);

    // IOC 提取
    const urls = new Set(), domains = new Set(), ips = new Set(), emails = new Set();
    for (const m of (fullText + "\n" + raw.match(/<[^>]+>/g)?.slice(0, 200)?.join("\n") || "").matchAll(/https?:\/\/[^\s"'<>)\]]+/gi)) {
      let u = m[0].replace(/[.,;)\]]+$/, "");
      urls.add(u);
      try { const host = new URL(u).hostname; if (host) domains.add(host.toLowerCase()); } catch { /* ignore */ }
    }
    for (const m of fullText.matchAll(/\b(?:www\.)?[a-z0-9][a-z0-9-]{0,40}\.(?:com|net|org|cn|top|xyz|vip|cc|club|icu|buzz|work|info|me|io|co|ru|tk|pw|site|online|link)\b/gi)) domains.add(m[0].toLowerCase().replace(/^www\./, ""));
    for (const m of (raw.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [])) if (!/^0\.|^127\./.test(m)) ips.add(m);
    for (const m of fullText.matchAll(/[\w.+-]+@[\w-]+\.[\w.-]+/g)) emails.add(m[0].toLowerCase());
    if (from.addr) emails.add(from.addr);
    if (replyTo.addr) emails.add(replyTo.addr);
    if (retPath.addr) emails.add(retPath.addr);
    const urlsArr = [...urls];
    const badUrls = urlsArr.filter((u) => /\d+\.\d+\.\d+\.\d+/.test(u) || /bit\.ly|tinyurl|t\.cn|url\.cn|suo\.im|dwz\.cn/i.test(u) || /@/.test(u) || (/xn--/i.test(u)));
    const badTld = [...domains].filter((d) => /\.(top|xyz|vip|cc|club|icu|buzz|tk|pw|ru|work|icu|site|online|link)$/i.test(d) && d !== from.domain);
    const lookalike = [];
    const fdom = from.domain;
    if (fdom) {
      for (const d of domains) {
        if (d === fdom) continue;
        const strip = (x) => x.replace(/[-_.]/g, "");
        const a = strip(d), b = strip(fdom);
        if (a !== b && (a.includes(b) || b.includes(a) || (Math.abs(a.length - b.length) <= 2 && a.slice(0, 4) === b.slice(0, 4)))) lookalike.push(d);
      }
    }

    const KW = /(紧急|立即|马上|否则|冻结|封停|停用|验证码|校验码|密码|口令|账号|账户|转账|汇款|打款|中奖|领取|补贴|退税|发票|工资|奖金|点击|登录|安全中心|异常登录|身份验证|重新认证|附件|扫码|客服)/g;
    const kwHits = new Map();
    for (const m of fullText.matchAll(KW)) kwHits.set(m[0], (kwHits.get(m[0]) || 0) + 1);
    const kwTop = [...kwHits.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10);

    const dangerExt = /\.(exe|scr|js|jse|vbs|vbe|bat|cmd|ps1|hta|jar|lnk|iso|img|docm|xlsm|pptm|msi|com|pif|reg|wsf)$/i;
    const attachInfo = attachments.map((a) => ({
      name: a.fname || "(无名附件)", size: a.content.length, type: a.ct, danger: dangerExt.test(a.fname || ""),
      doubleExt: /\.(?:pdf|docx?|xlsx?|jpg|png|txt)\.(?:exe|scr|js|vbs|bat|cmd|lnk)$/i.test(a.fname || ""),
    }));

    // 风险评分
    let score = 0;
    const reasons = [];
    for (const [k, v] of [["SPF", spf], ["DKIM", dkim], ["DMARC", dmarc]]) {
      if (/fail|softfail|permerror|temperror/i.test(v)) { score += 3; reasons.push(`${k} 认证失败（${v}）`); }
      else if (/none/i.test(v)) { score += 1; reasons.push(`${k} 无认证记录（none）`); }
    }
    if (replyTo.addr && from.addr && replyTo.domain && from.domain && replyTo.domain !== from.domain) { score += 3; reasons.push(`Reply-To 域名（${replyTo.domain}）与 From（${from.domain}）不一致`); }
    if (retPath.addr && from.addr && retPath.domain && from.domain && retPath.domain !== from.domain) { score += 2; reasons.push(`Return-Path（${retPath.domain}）与 From（${from.domain}）不一致（常见伪造）`); }
    if (attachInfo.some((a) => a.danger || a.doubleExt)) { score += 4; reasons.push("含可执行 / 宏 / 双扩展名危险附件"); }
    if (badUrls.length) { score += 2; reasons.push(`含可疑 URL ${badUrls.length} 条（IP 直连 / 短链 / user@ / punycode）`); }
    if (lookalike.length) { score += 2; reasons.push(`发现仿冒域名：${lookalike.slice(0, 3).join(", ")}`); }
    if (badTld.length) { score += 1; reasons.push(`含高风险后缀域名：${badTld.slice(0, 3).join(", ")}`); }
    if (kwTop.reduce((n, [, c]) => n + c, 0) >= 4) { score += 2; reasons.push("正文含较多社工 / 诱导话术关键词"); }
    if (from.name && /@|客服|官方|财务|银行|admin|security/i.test(from.name)) { score += 1; reasons.push("发件人显示名含官方/客服字样"); }
    const flags = findFlags(subject + "\n" + fullText);
    if (flags.length) reasons.push("发现 flag（题目邮件）");
    const risk = score >= 5 ? "★★★ 高风险（高度疑似钓鱼 / 伪造邮件）" : score >= 2 ? "★★ 中风险（存在可疑迹象）" : "★ 低风险（未见明显伪造迹象）";

    const lines = [
      `钓鱼邮件研判：${(ctx && ctx.name) || "mail.eml"}　${fmtSize(bytes.length)}`,
      `风险结论：${risk}`,
      reasons.length ? "依据：" + reasons.join("；") : "依据：未命中伪造评分规则",
      "",
      "【基本信息】",
      `  主题：${subject || "(空)"}`,
      `  发件人：${from.name || "(无显示名)"} <${from.addr || "?"}>`,
      `  收件人：${to.name || ""} <${to.addr || "?"}>`,
      `  回复至 Reply-To：${replyTo.addr || "(无)"}`,
      `  退回路径 Return-Path：${retPath.addr || "(无)"}`,
      `  日期：${date || "(无)"}　Message-ID：${msgId || "(无)"}`,
      `  客户端：${mailer || "(无)"}`,
      "",
      "【认证链路】",
      `  SPF：${spf || "未提供"}　DKIM：${dkim || "未提供"}　DMARC：${dmarc || "未提供"}`,
      ...((h.received || []).slice(0, 5).map((r, i) => `  Received[${i + 1}]：${r.slice(0, 140)}`)),
      "",
      `【链接与域名】（URL ${urls.size} 条 / 域名 ${domains.size} 个 / IP ${ips.size} 个）`,
      ...urlsArr.slice(0, 12).map((u) => `  ${badUrls.includes(u) ? "⚠" : "·"} ${u.slice(0, 180)}`),
      domains.size ? `  域名：${[...domains].slice(0, 15).join("、")}` : "",
      ips.size ? `  IP：${[...ips].slice(0, 12).join("、")}` : "",
      lookalike.length ? `  ⚠ 疑似仿冒：${lookalike.slice(0, 8).join("、")}` : "",
      "",
      `【附件】（${attachInfo.length} 个）`,
      attachInfo.length ? "" : "  无附件",
      ...attachInfo.slice(0, 12).map((a) => `  ${a.danger || a.doubleExt ? "⚠" : "·"} ${a.name}  ${fmtSize(a.size)}  ${a.type}${a.danger ? "  [危险扩展名]" : ""}${a.doubleExt ? "  [双扩展名]" : ""}`),
      "",
      "【正文】",
      fullText.replace(/\s+/g, " ").trim().slice(0, 1200) || "(无正文)",
      "",
      kwTop.length ? "【话术关键词】" + kwTop.map(([k, c]) => `${k}×${c}`).join("、") : "【话术关键词】无明显诱导词",
      ...(flags.length ? ["", "★ Flag：" + flags.join("  |  ")] : []),
      "",
      "【处置建议】",
      "  · 不要点击邮件内链接，不要打开附件；先在隔离环境核验发件域名的 SPF/DKIM/DMARC 与真实归属。",
      "  · Reply-To / Return-Path 与 From 域不一致、或含短链/IP 直连 URL 时，按钓鱼邮件上报并封禁相关域名与 IP。",
    ].filter((x) => x !== "");
    return { text: lines.join("\n") };
  },
});

/* ================= 11) 取证溯源分析（日志 / pcap 统一溯源） ================= */

const TRACE_RULES = [
  ["SQL 注入", /(union\s*(?:all\s*)?select|information_schema|extractvalue\s*\(|updatexml\s*\(|\bsleep\s*\(\s*\d|benchmark\s*\(|'\s*or\s*'?1'?\s*=\s*'?1|--\s|\/\*!)/i],
  ["路径穿越 / LFI", /(\.\.[\/\\]|%2e%2e%2f|%252e|\/etc\/passwd|\/proc\/self|php:\/\/|file:\/\/|win\.ini)/i],
  ["命令执行 / RCE", /(cmd=|exec=|system\s*\(|passthru|shell_exec|\$\{jndi:|whoami|wget\s+http|curl\s+http|powershell|base64_decode\s*\()/i],
  ["XSS", /(<script|onerror\s*=|onload\s*=|javascript:|alert\s*\(|document\.cookie)/i],
  ["SSRF", /(=(https?|gopher|dict|file):\/\/|169\.254\.169\.254|127\.0\.0\.1:|metadata\.google)/i],
  ["上传 / WebShell", /(multipart\/form-data|\/upload|\.php\.|\.jsp\.|webshell|eval\s*\(|\/uploads?\/.*\.(php|jsp|asp))/i],
  ["Log4Shell", /\$\{jndi:(ldap|rmi|dns|http)/i],
  ["反序列化", /(rO0AB|aced0005|ysoserial|O:\d+:"|__reduce__|pickle)/i],
  ["扫描器 UA", /(sqlmap|nikto|nmap|masscan|dirsearch|gobuster|ffuf|wfuzz|nuclei|xray|awvs|nessus|acunetix|wpscan)/i],
];
const TRACE_UA = /(sqlmap|nikto|nmap|masscan|dirsearch|gobuster|ffuf|wfuzz|nuclei|xray|awvs|nessus|acunetix|wpscan|hydra|python-requests|curl\/|wget\/|go-http-client)/i;

function extractIocs(text) {
  const ips = new Map(), domains = new Map(), urls = new Set(), emails = new Set(), hashes = new Set();
  for (const m of text.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) {
    if (/^\d+\.\d+\.\d+\.\d+$/.test(m[0]) && m[0].split(".").every((x) => +x <= 255)) ips.set(m[0], (ips.get(m[0]) || 0) + 1);
  }
  for (const m of text.matchAll(/https?:\/\/[^\s"'<>)\]]+/gi)) { urls.add(m[0].replace(/[.,;)\]]+$/, "")); if (urls.size >= 80) break; }
  for (const m of text.matchAll(/\b(?:[a-z0-9-]{2,}\.)+(?:com|net|org|cn|top|xyz|vip|cc|club|icu|info|me|io|ru|tk|pw|site|online|link)\b/gi)) {
    const d = m[0].toLowerCase(); domains.set(d, (domains.get(d) || 0) + 1);
  }
  for (const m of text.matchAll(/[\w.+-]+@[\w-]+\.[\w.-]+/g)) { emails.add(m[0].toLowerCase()); if (emails.size >= 40) break; }
  for (const m of text.matchAll(/\b[0-9a-fA-F]{32,64}\b/g)) { hashes.add(m[0]); if (hashes.size >= 30) break; }
  return { ips, domains, urls, emails, hashes };
}

register({
  id: "forensic-trace",
  cat: "log",
  name: "取证溯源分析（Web / 认证 / Windows 日志 / pcap）",
  desc: "拖入一份证据文件自动识别并做攻击溯源：Web 访问日志（Nginx/Apache/IIS/JSON lines）→ 嫌疑 IP 排名 + 攻击手法 + 时间线；auth.log/secure → 爆破与成功登录判定；Windows 事件文本 / XML；pcap 走流量情报速览；最后汇总 IOC（IP/域名/URL/邮箱/哈希）与 flag。",
  tags: ["溯源", "取证", "日志", "脚本内置"],
  kind: "file",
  params: [
    { key: "rows", label: "时间线最多展示行数", type: "number", default: 40 },
  ],
  runFile: async (bytes, p, ctx) => {
    const name = (ctx && ctx.name) || "evidence";
    const kind = sniffKind(bytes);
    if (kind === "pcap" || kind === "pcapng") {
      const lines = [`取证溯源分析（pcap）：${name}　${fmtSize(bytes.length)}`];
      try {
        const intelOp = getOp("pcap-intel");
        if (intelOp) {
          const r = await intelOp.runFile(bytes, { max: 15, all: false }, ctx);
          lines.push("", String(r && r.text || ""));
        } else lines.push("当前环境未加载流量情报模块。");
      } catch (e) { lines.push("pcap 解析失败：" + e.message); }
      return { text: lines.join("\n") };
    }
    const text = decodeAny(bytes);
    const lines = [`取证溯源分析：${name}　${fmtSize(bytes.length)}`];
    const flags = new Set(findFlags(text));
    const maxRows = Math.max(5, Math.min(200, Number(p.rows) || 40));
    let type = "普通文本日志";
    const webRe = /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^"]*?)(?:\s+HTTP\/[\d.]+)?"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?/;
    const webLines = text.split(/\r?\n/).filter((l) => webRe.test(l));
    const isAuth = /sshd\[\d+\]|Failed password|Accepted (?:password|publickey)|Invalid user|pam_unix\(sshd:session\)/i.test(text);
    const isWin = /<Event\b|EventID|Event ID/i.test(text);

    if (webLines.length >= 3) {
      type = "Web 访问日志";
      const rows = [];
      for (const line of webLines) {
        const m = line.match(webRe);
        if (!m) continue;
        rows.push({ ip: m[1], time: m[2], method: m[3], url: m[4], status: parseInt(m[5], 10), bytes: m[6], ua: m[8] || m[7] || "" });
      }
      const byIp = new Map();
      for (const r of rows) {
        if (!byIp.has(r.ip)) byIp.set(r.ip, { ip: r.ip, n: 0, score: 0, attacks: new Map(), s404: 0, ok200: 0, paths: new Set(), first: r.time, last: r.time });
        const g = byIp.get(r.ip);
        g.n++; g.paths.add(r.url); g.last = r.time;
        if (r.status === 404) g.s404++;
        if (r.status === 200) g.ok200++;
        const hay = r.url + " " + r.ua;
        for (const [label, re] of TRACE_RULES) if (re.test(hay)) { g.attacks.set(label, (g.attacks.get(label) || 0) + 1); g.score += 3; }
        if (TRACE_UA.test(r.ua)) g.score += 2;
        if (r.status === 404) g.score += 0.2;
        if (r.status === 200 && /\.(php|jsp|aspx?)$/i.test(r.url)) g.score += 0.8;
      }
      const ranked = [...byIp.values()].sort((a, b) => b.score - a.score || b.n - a.n);
      lines.push(`数据类型：${type}　有效记录 ${rows.length} 行　独立 IP ${byIp.size} 个`);
      lines.push("", "【嫌疑 IP 排名】");
      for (const g of ranked.slice(0, 10)) {
        lines.push(`  ★ ${g.ip}　请求 ${g.n} 次　404×${g.s404}　200×${g.ok200}　评分 ${g.score.toFixed(1)}${g.attacks.size ? "　手法：" + [...g.attacks.entries()].map(([k, v]) => `${k}×${v}`).join("、") : ""}`);
      }
      // 时间线（聚焦最可疑 IP）
      const top = ranked[0];
      if (top) {
        const evs = rows.filter((r) => r.ip === top.ip).slice(0, maxRows);
        lines.push("", `【关键时间线 · 聚焦 ${top.ip}】（${evs.length} 条）`);
        for (const r of evs) lines.push(`  ${r.time}  ${r.ip}  ${r.method} ${r.url.slice(0, 120)} → ${r.status}${r.ua ? "  UA " + r.ua.slice(0, 60) : ""}`);
      }
      const iocs = extractIocs(text);
      lines.push("", "【IOC 汇总】", `  IP：${[...iocs.ips.keys()].slice(0, 15).join("、") || "无"}`);
      lines.push(`  域名：${[...iocs.domains.keys()].slice(0, 15).join("、") || "无"}`);
      lines.push(`  URL：${[...iocs.urls].slice(0, 8).join(" | ") || "无"}`);
      if (iocs.hashes.size) lines.push(`  哈希：${[...iocs.hashes].slice(0, 8).join("、")}`);
      lines.push("", "【下一步】", "  · 对排名靠前的 IP 查 WebShell 落地/上传成功记录（200 + 动态脚本 + 文件参数），必要时用「攻击链重建」「上传/落地/外传识别」细化。");
    } else if (isAuth) {
      type = "Linux 认证日志（auth.log / secure）";
      const evs = [];
      for (const line of text.split(/\r?\n/)) {
        if (!/sshd|Failed password|Accepted |Invalid user|session opened|session closed|sudo|useradd/i.test(line)) continue;
        const ip = (line.match(/(?:from|by)\s+((?:\d{1,3}\.){3}\d{1,3})/) || [])[1] || "";
        const user = (line.match(/(?:for (?:invalid user )?|user=)([A-Za-z0-9_.\-]+)/) || [])[1] || (line.match(/Failed password for (?:invalid user )?(\S+)/) || [])[1] || "";
        const ok = /Accepted (?:password|publickey|keyboard-interactive)/i.test(line);
        const fail = /Failed password|Invalid user|authentication failure/i.test(line);
        evs.push({ line, ip, user, ok, fail });
      }
      const byIp = new Map();
      for (const e of evs) {
        if (!e.ip) continue;
        if (!byIp.has(e.ip)) byIp.set(e.ip, { ip: e.ip, fails: 0, oks: 0, users: new Set(), lines: [] });
        const g = byIp.get(e.ip);
        if (e.fail) g.fails++;
        if (e.ok) g.oks++;
        if (e.user) g.users.add(e.user);
        g.lines.push(e);
      }
      const ranked = [...byIp.values()].sort((a, b) => b.fails - a.fails || b.oks - a.oks);
      lines.push(`数据类型：${type}　相关事件 ${evs.length} 条　来源 IP ${byIp.size} 个`);
      lines.push("", "【嫌疑 IP 排名】");
      for (const g of ranked.slice(0, 10)) {
        const brute = g.fails >= 10 || (g.fails >= 5 && g.oks > 0);
        lines.push(`  ${brute ? "★" : "·"} ${g.ip}　失败 ${g.fails} 次　成功 ${g.oks} 次　用户：${[...g.users].slice(0, 6).join(",") || "-"}${brute ? "　⚠ 疑似爆破" : ""}${g.oks && brute ? "，且存在成功登录！" : ""}`);
      }
      lines.push("", "【关键时间线】");
      for (const e of evs.filter((x) => x.fail || x.ok).slice(0, maxRows)) lines.push("  " + e.line.slice(0, 180));
      const iocs = extractIocs(text);
      lines.push("", "【IOC】", `  IP：${[...iocs.ips.keys()].slice(0, 15).join("、") || "无"}`);
      lines.push("", "【下一步】", "  · 若出现「先多次失败、后 Accepted」，说明口令已被爆破成功：立即锁定该 IP 并排查账号；可配合「认证日志分析」看失败用户字典。");
    } else {
      if (isWin) type = "Windows 事件日志（文本 / XML / CSV）";
      else if (/^\{.*"[\w-]+"\s*:/m.test(text)) type = "JSON lines 日志";
      else if (/\b(?:GET|POST)\s+\/|HTTP\/1\.[01]"/.test(text)) type = "半结构化访问日志";
      const rows = text.split(/\r?\n/).filter(Boolean);
      const iocs = extractIocs(text);
      const suspicious = [];
      for (const line of rows) {
        let hit = false;
        for (const [label, re] of TRACE_RULES) if (re.test(line)) { hit = true; break; }
        if (hit || TRACE_UA.test(line)) suspicious.push(line);
      }
      lines.push(`数据类型：${type}　行数 ${rows.length}`);
      lines.push("", "【可疑行】" + (suspicious.length ? `（${suspicious.length} 条，展示前 ${Math.min(maxRows, suspicious.length)} 条）` : "未命中攻击特征"));
      for (const l of suspicious.slice(0, maxRows)) lines.push("  " + l.slice(0, 200));
      lines.push("", "【IOC 汇总】",
        `  IP（${iocs.ips.size}）：${[...iocs.ips.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12).map(([k, v]) => `${k}×${v}`).join("、") || "无"}`,
        `  域名：${[...iocs.domains.keys()].slice(0, 12).join("、") || "无"}`,
        `  URL：${[...iocs.urls].slice(0, 8).join(" | ") || "无"}`,
        `  邮箱：${[...iocs.emails].slice(0, 10).join("、") || "无"}`);
      if (iocs.hashes.size) lines.push(`  哈希：${[...iocs.hashes].slice(0, 10).join("、")}`);
      lines.push("", "【提示】若这是 Windows 事件日志，请优先用「EVTX 快读」保留结构化字段；若是 Web 访问日志但行数很少，请确认格式是否被截断。");
    }
    if (flags.size) lines.push("", "★ Flag：" + [...flags].join("  |  "));
    return { text: lines.join("\n") };
  },
});

/* ================= 12) 流量自动找 flag ================= */

register({
  id: "pcap-autoflag",
  cat: "traffic",
  name: "流量自动找 flag（全流扫描 + 情报速览）",
  desc: "流量题兜底自动找 flag：解析 pcap/pcapng 后扫描所有包载荷、TCP 流方向、URL 编码、Base64 片段，并合并「流量情报速览」已解出的 gzip/chunked HTTP 内容与 flag；按来源去重列出命中位置。",
  tags: ["pcap", "flag", "自动", "脚本内置"],
  kind: "file",
  params: [
    { key: "all", label: "同时列出所有候选（非标准 flag 前缀）", type: "bool", default: false },
  ],
  runFile: async (bytes, p, ctx) => {
    let cap;
    try { cap = parseCapture(bytes); } catch (e) { return { text: `无法解析为 pcap/pcapng：${e.message}。请确认拖入的是抓包文件。` }; }
    const { streams, decoded } = buildStreams(cap.packets, cap.linktype);
    const hits = new Map(); // flag -> Set(位置)
    const addHit = (flag, where) => {
      if (!flag) return;
      if (!hits.has(flag)) hits.set(flag, new Set());
      const s = hits.get(flag);
      if (s.size < 8) s.add(where);
    };
    const scan = (text, where) => {
      if (!text) return;
      for (const f of findFlags(text)) addHit(f, where);
      // URL 编码解一层
      if (text.includes("%")) {
        try { const u = decodeURIComponent(text); if (u !== text) for (const f of findFlags(u)) addHit(f, where + "（URL 解码）"); } catch { /* ignore */ }
      }
    };
    const latin1 = new TextDecoder("latin1");
    // 1) 逐包载荷
    for (const { d } of decoded) {
      if (!d || !d.payload || !d.payload.length) continue;
      scan(latin1.decode(d.payload), `包载荷 ${d.proto || "?"} ${d.src || "?"}→${d.dst || "?"}`);
    }
    // 2) 每条 TCP 流双向
    for (const s of streams.values()) {
      for (const dir of ["c2s", "s2c"]) {
        const b = s.pieces[dir];
        if (!b || !b.length) continue;
        const t = latin1.decode(b);
        scan(t, `流 ${s.key} ${dir}`);
        // Base64 片段
        let n = 0;
        for (const m of t.matchAll(/[A-Za-z0-9+/_-]{16,}={0,2}/g)) {
          if (++n > 120) break;
          if (m[0].length > 20000) continue;
          const db = bytesFromBase64(m[0].replace(/-/g, "+").replace(/_/g, "/"));
          if (!db || !db.length) continue;
          const dt = decodeAny(db);
          if (FLAG_T.test(dt)) scan(dt, `流 ${s.key} ${dir} Base64 解码`);
        }
      }
    }
    // 3) 合并 pcap-intel（处理 HTTP chunked/gzip 正文等）
    try {
      const intelOp = getOp("pcap-intel");
      if (intelOp) {
        const r = await intelOp.runFile(bytes, { max: 80, all: true }, ctx);
        const it = String(r && r.text || "");
        for (const f of findFlags(it)) addHit(f, "流量情报速览");
        for (const line of it.split(/\r?\n/)) {
          const m = line.match(/^\s*★\s*Flag（\d+ 个）：(.+)$/);
          if (m) for (const f of findFlags(m[1])) addHit(f, "流量情报速览（HTTP 解压/重组）");
        }
      }
    } catch { /* intel 不可用不影响扫描 */ }

    const lines = [`流量自动找 flag：${(ctx && ctx.name) || ""}　${fmtSize(bytes.length)}　${cap.format}`, `包数 ${cap.packets.length}　TCP 流 ${streams.size}　载荷 ${decoded.length} 个`];
    if (hits.size) {
      lines.push("", `★ 找到 ${hits.size} 个 flag 候选：`);
      let i = 0;
      for (const [f, wh] of hits) {
        lines.push(`  ${++i}. ${f}`);
        lines.push(`     位置：${[...wh].join("；")}`);
      }
    } else {
      lines.push("", "未直接找到 flag。可能原因与下一步：", "  · flag 藏在加密 WebShell / TLS 内：用「WebShell 流量解密」「TLS 指纹与证书」；",
        "  · 需要 USB 键盘 / 鼠标还原：用「USB HID 键盘还原」；", "  · 是 DNS 隧道 / ICMP 隐蔽信道：用「DNS 隧道还原」「ICMP 载荷 / 隧道」；",
        "  · 非标准前缀：勾选参数 all 或用「流量情报速览」「全流量关键字」人工排查。");
    }
    if (p.all) {
      // 非标准候选：所有 xxx{...} 形式
      const cands = new Set();
      const scanLoose = (t) => { for (const m of String(t).matchAll(/[A-Za-z][A-Za-z0-9_]{1,20}\{[^{}\r\n]{4,120}\}/g)) cands.add(m[0]); };
      for (const { d } of decoded) if (d && d.payload) scanLoose(latin1.decode(d.payload));
      for (const s of streams.values()) { scanLoose(latin1.decode(s.pieces.c2s)); scanLoose(latin1.decode(s.pieces.s2c)); }
      const rest = [...cands].filter((x) => !hits.has(x)).slice(0, 30);
      if (rest.length) lines.push("", `其他花括号候选（${rest.length} 个）：`, ...rest.map((x) => "  · " + x));
    }
    return { text: lines.join("\n") };
  },
});
