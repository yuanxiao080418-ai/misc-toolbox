/*
 * dropfile.js — 全站拖拽投放的统一识别层（作者：圆肖）
 *
 * 目的：任何页面拖入任何文件，都要先「认出这是什么、内容是什么」，
 *      再决定是就地当文本用，还是跳到对应的文件操作，绝不把页面导航丢给浏览器。
 *
 * 对外三个函数：
 *   detectFile(bytes, name) → 识别结果（类型、文本判定、推荐操作、摘要）
 *   bytesToText(bytes)      → 尽最大努力把字节还原成文本（BOM / UTF-16 / UTF-8 / GBK 兜底）
 *   classifyKind(bytes)     → 只取类型标签
 *
 * 纯函数，不碰 DOM、不发请求、不依赖外部资源，离线可用。
 */
import { printableRatio, hexOf } from "./util.js";

/* ---------------- 魔数 → 语义类别 ---------------- */
/* 每条：sig 十六进制前缀，kind 语义类别，label 人话名称，ops 推荐操作（按顺序取第一个可用的） */
const SIGNATURES = [
  { sig: "89504e470d0a1a0a", kind: "image", label: "PNG 图像", ops: ["png-chunks", "lsb-extract", "bit-plane", "apng-frames", "entropy-scan"] },
  { sig: "ffd8ff", kind: "image", label: "JPEG 图像", ops: ["jpeg-info", "lsb-extract", "steghide", "carve"] },
  { sig: "474946383", kind: "image", label: "GIF 动画", ops: ["gif-meta", "gif-frames", "gif-diff"] },
  { sig: "424d", kind: "image", label: "BMP 位图", ops: ["bit-plane", "lsb-extract", "steghide"] },
  { sig: "49492a00", kind: "image", label: "TIFF 图像", ops: ["file-identify", "hexview"] },
  { sig: "4d4d002a", kind: "image", label: "TIFF 图像", ops: ["file-identify", "hexview"] },
  { sig: "52494646", kind: "riff", label: "RIFF 容器（WAV/AVI/WebP）", ops: ["wav-info", "audio-lsb", "spectrogram"] },
  { sig: "25504446", kind: "pdf", label: "PDF 文档", ops: ["pdf-structure", "carve", "strings"] },
  { sig: "504b0304", kind: "zip", label: "ZIP / Office 归档", ops: ["zip-structure", "zip-auto-crack", "a7z-extract", "zip-extract", "zip-nest", "zip-matryoshka", "archive-notes", "office-unpack"] },
  { sig: "504b0506", kind: "zip", label: "ZIP 空归档", ops: ["zip-structure", "zip-auto-crack", "a7z-extract"] },
  { sig: "504b0708", kind: "zip", label: "ZIP 分卷 / 追加块", ops: ["zip-structure", "zip-auto-crack", "a7z-extract"] },
  { sig: "526172211a07", kind: "rar", label: "RAR 归档", ops: ["one-archive", "a7z-extract", "a7z-list", "zip-nest", "archive-notes", "archive-guide"] },
  { sig: "377abcaf271c", kind: "7z", label: "7-Zip 归档", ops: ["one-archive", "a7z-extract", "a7z-list", "zip-nest", "archive-notes", "archive-guide"] },
  { sig: "1f8b08", kind: "gzip", label: "GZIP 压缩", ops: ["a7z-extract", "carve", "file-identify"] },
  { sig: "425a68", kind: "bzip2", label: "BZIP2 压缩", ops: ["a7z-extract", "file-identify"] },
  { sig: "fd377a585a00", kind: "xz", label: "XZ 压缩", ops: ["a7z-extract", "file-identify"] },
  { sig: "28b52ffd", kind: "zstd", label: "Zstandard 压缩", ops: ["a7z-extract", "file-identify"] },
  { sig: "7f454c46", kind: "exe", label: "ELF 可执行", ops: ["elf-info", "strings", "entropy-scan"] },
  { sig: "4d5a", kind: "exe", label: "PE / DOS 可执行", ops: ["pe-info", "strings", "entropy-scan"] },
  { sig: "cafebabe", kind: "exe", label: "Java class / Mach-O fat", ops: ["file-identify", "strings"] },
  { sig: "6465780a", kind: "exe", label: "Android DEX", ops: ["strings", "file-identify"] },
  { sig: "7b5c727466", kind: "doc", label: "RTF 文档", ops: ["strings", "carve"] },
  { sig: "d0cf11e0a1b11ae1", kind: "doc", label: "OLE2 复合文档（doc/xls/ppt）", ops: ["ole-doc", "strings", "carve"] },
  { sig: "4f676753", kind: "audio", label: "OGG 音频", ops: ["spectrogram", "audio-lsb", "strings"] },
  { sig: "664c6143", kind: "audio", label: "FLAC 音频", ops: ["spectrogram", "audio-lsb"] },
  { sig: "494433", kind: "audio", label: "MP3（ID3 标签）", ops: ["one-audio", "mp3stego-extract", "mp3-info", "spectrogram"] },
  { sig: "fffb", kind: "audio", label: "MP3 音频（无 ID3）", ops: ["one-audio", "mp3stego-extract", "mp3-info", "spectrogram"] },
  { sig: "fff3", kind: "audio", label: "MP3 音频（无 ID3）", ops: ["one-audio", "mp3stego-extract", "mp3-info", "spectrogram"] },
  { sig: "fffa", kind: "audio", label: "MP3 音频（无 ID3）", ops: ["one-audio", "mp3stego-extract", "mp3-info", "spectrogram"] },
  { sig: "fff2", kind: "audio", label: "MP3 音频（无 ID3）", ops: ["one-audio", "mp3stego-extract", "mp3-info", "spectrogram"] },
  { sig: "fff1", kind: "audio", label: "AAC 音频", ops: ["spectrogram", "audio-lsb"] },
  { sig: "1a45dfa3", kind: "video", label: "Matroska / WebM", ops: ["file-identify", "strings"] },
  { sig: "3026b2758e66cf11", kind: "video", label: "ASF / WMV", ops: ["file-identify", "strings"] },
  { sig: "4d546864", kind: "audio", label: "MIDI", ops: ["strings", "file-identify"] },
  { sig: "49536328", kind: "lnk", label: "Windows 快捷方式 LNK", ops: ["win-artifacts", "strings"] },
  { sig: "52656766", kind: "reg", label: "Windows 注册表 hive", ops: ["win-artifacts", "strings"] },
  { sig: "454c4646", kind: "evtx", label: "Windows 事件日志 EVTX", ops: ["evtx-strings", "win-artifacts"] },
  { sig: "4e45531a", kind: "rom", label: "NES ROM", ops: ["file-identify", "strings"] },
  { sig: "4d534346", kind: "cab", label: "CAB 压缩", ops: ["a7z-extract", "file-identify"] },
];

/* 文本形态的编码特征：拖入 .txt 但内容是密文时给出「直接求解」 */
const TEXT_HINTS = [
  // 顺序有意义：纯 hex 同时满足 Base64 的字符集，必须先判 hex
  { re: /^(?:[0-9a-fA-F]{2}[\s,:-]?){8,}$/, name: "十六进制串", op: "base16" },
  { re: /^[01\s]{24,}$/, name: "二进制串", op: "text-binary" },
  { re: /^[A-Za-z0-9+/]{16,}={0,2}$/, name: "Base64 密文", op: "base64" },
  { re: /^[.\-−·_\s/|]{12,}$/, name: "摩斯电码", op: "morse" },
  { re: /^[ACGTacgt]{20,}$/, name: "DNA 序列", op: "dna" },
  { re: /^[!-u]{16,}$/, name: "Base85 / Ascii85", op: "base85" },
  { re: /^%[0-9a-fA-F]{2}(?:%[0-9a-fA-F]{2}|[A-Za-z0-9._~-])+/, name: "URL 编码", op: "url" },
];

/* ---------------- 基础工具 ---------------- */
function headHex(bytes, n = 16) {
  return hexOf(bytes.subarray(0, Math.min(n, bytes.length)));
}

/** 按魔数归类。返回 {kind,label,ops} 或 null */
export function classifyByMagic(bytes) {
  if (!bytes || bytes.length < 2) return null;
  const head = headHex(bytes, 16);
  let best = null;
  for (const s of SIGNATURES) {
    if (head.startsWith(s.sig)) {
      if (!best || s.sig.length > best.sig.length) best = s;
    }
  }
  if (best) return { kind: best.kind, label: best.label, ops: best.ops.slice() };

  // 补充：不以标准魔数开头但特征明确的
  const h4 = headHex(bytes, 4);
  if (h4 === "53514c69" || h4 === "53516c69") return { kind: "sqlite", label: "SQLite 数据库", ops: ["strings", "hexview"] };
  // pcap / pcapng
  if (bytes.length >= 24) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, Math.min(bytes.byteLength, 24));
    const magic = dv.getUint32(0, false);
    if (magic === 0xa1b2c3d4 || magic === 0xd4c3b2a1 || magic === 0xa1b23c4d || magic === 0x4d3cb2a1) {
      return { kind: "pcap", label: "pcap 流量包", ops: ["pcap-intel", "pcap-autoflag", "pcap-stats", "pcap-http", "pcap-strings", "pcap-usb"] };
    }
    if (magic === 0x0a0d0d0a) return { kind: "pcapng", label: "pcapng 流量包", ops: ["pcap-intel", "pcap-autoflag", "pcap-stats", "pcap-http", "pcap-strings"] };
  }
  // 文本形态：.eml 邮件 / 按键精灵鼠标录制脚本（看开头 4KB 的头部特征）
  if (bytes.length >= 8) {
    let headTxt = "";
    try { headTxt = new TextDecoder("utf-8", { fatal: false }).decode(bytes.subarray(0, Math.min(4096, bytes.length))); } catch { headTxt = ""; }
    const hdrHits = (headTxt.match(/^(?:Received|From|Return-Path|Reply-To|To|Subject|Date|Message-ID|MIME-Version|Content-Type|Authentication-Results|Delivered-To|X-[A-Za-z-]+):/gim) || []).length;
    if (hdrHits >= 3) return { kind: "eml", label: "邮件 .eml（钓鱼研判）", ops: ["eml-analyze", "forensic-trace", "strings"] };
    if (/MoveTo\s+-?\d+\s*,/.test(headTxt)) return { kind: "script", label: "按键精灵鼠标录制脚本", ops: ["mouse-script", "strings"] };
  }
  // 内存镜像常见头部
  if (bytes.length > 0x100) {
    const h8 = headHex(bytes, 8);
    if (h8.startsWith("454c464c495445")) return { kind: "memdump", label: "LiME 内存镜像", ops: ["mem-image-identify", "mem-strings-triage"] };
  }
  return null;
}

/* ---------------- 文本判定与解码 ---------------- */
/** 解码字节为文本。返回 {text, encoding, confident}。confident=false 表示是猜的 */
export function bytesToText(bytes) {
  if (!bytes || !bytes.length) return { text: "", encoding: "empty", confident: true };

  // 1) BOM 优先
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return { text: new TextDecoder("utf-8").decode(bytes.subarray(3)), encoding: "UTF-8 BOM", confident: true };
  }
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
    try { return { text: new TextDecoder("utf-16le").decode(bytes.subarray(2)), encoding: "UTF-16LE", confident: true }; } catch { /* 继续 */ }
  }
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    try { return { text: new TextDecoder("utf-16be").decode(bytes.subarray(2)), encoding: "UTF-16BE", confident: true }; } catch { /* 继续 */ }
  }

  // 2) 严格 UTF-8
  try {
    const t = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return { text: t, encoding: "UTF-8", confident: true };
  } catch { /* 落到下一步 */ }

  // 3) GBK 兜底（中文 Windows 默认 ANSI）
  try {
    const t = new TextDecoder("gbk", { fatal: true }).decode(bytes);
    return { text: t, encoding: "GBK / GB18030", confident: true };
  } catch { /* 落到下一步 */ }

  // 4) 宽松 UTF-8 并标记不确定
  return { text: new TextDecoder("utf-8", { fatal: false }).decode(bytes), encoding: "UTF-8（含非法字节）", confident: false };
}

/** 是否应当按文本对待。返回 {isText, reason, printable, nulRate, cjk} */
export function probeText(bytes) {
  if (!bytes || !bytes.length) return { isText: true, reason: "空文件", printable: 1, nulRate: 0, cjk: 0 };
  const sample = bytes.subarray(0, 8192);
  let nul = 0;
  for (const b of sample) if (b === 0) nul++;
  const nulRate = nul / sample.length;
  const pr = printableRatio(sample);

  // UTF-16 文本含大量 NUL，先排除掉再判断
  const looksUtf16 = nulRate > 0.25 && nulRate < 0.62 && (bytes.length % 2 === 0 || bytes.length % 2 === 1);

  const { text, confident } = bytesToText(sample);
  let cjk = 0;
  for (const ch of text) {
    const c = ch.codePointAt(0);
    if (c >= 0x4e00 && c <= 0x9fff) cjk++;
  }
  const cjkRate = text.length ? cjk / text.length : 0;
  const ctrl = (text.match(/[\u0000-\u0008\u000b\u000e-\u001f]/g) || []).length;
  const ctrlRate = text.length ? ctrl / text.length : 1;

  if (nulRate === 0 && ctrlRate < 0.01 && (pr > 0.9 || cjkRate > 0.05)) {
    return { isText: true, reason: cjkRate > 0.05 ? "中文文本" : "可打印文本", printable: pr, nulRate, cjk };
  }
  if (looksUtf16 && /^[\u0020-\u007e\u4e00-\u9fff\u3000-\u303f\uff00-\uffef\s]+$/.test(text.slice(0, 2000))) {
    return { isText: true, reason: "UTF-16 文本（含 NUL）", printable: pr, nulRate, cjk };
  }
  if (pr > 0.95 && nulRate < 0.005 && ctrlRate < 0.02 && confident) {
    return { isText: true, reason: "文本（含少量控制符）", printable: pr, nulRate, cjk };
  }
  return { isText: false, reason: "二进制数据", printable: pr, nulRate, cjk };
}

/* ---------------- 文本内容题型提示 ---------------- */
/** 对文本内容给出「这像什么密文 / 该进哪个操作」 */
export function hintText(text) {
  const s = String(text || "").trim();
  if (!s) return null;
  const first = s.split(/\r?\n/, 1)[0];
  for (const h of TEXT_HINTS) {
    if (h.re.test(first.length > 120 ? first.slice(0, 120) : first)) return { name: h.name, op: h.op };
  }
  // 大量 %xx 不要求整行匹配
  if ((s.match(/%[0-9a-fA-F]{2}/g) || []).length > 6) return { name: "URL 编码", op: "url" };
  if ((s.match(/&(?:#x?[0-9a-fA-F]+|[a-zA-Z]+);/g) || []).length > 4) return { name: "HTML 实体", op: "html-entity" };
  if ((s.match(/\\u[0-9a-fA-F]{4}/g) || []).length > 4) return { name: "Unicode 转义", op: "unicode-escape" };
  // 零宽字符常被夹在正常字符之间，连续串判定会漏，按总数判定；
  // 范围要覆盖 330k 用到的 U+202C（PDF）以及双向控制符 / 数学不可见操作符。
  if (/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u180e\u061c]{6,}/.test(s)) {
    return { name: "零宽字符隐写", op: "zero-width" };
  }
  {
    const zw = (s.match(/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u180e\u061c]/g) || []).length;
    if (zw >= 6) return { name: "零宽字符隐写", op: "zero-width" };
  }
  // 与佛论禅 / 佛曰（佛字表密文，整段都是佛经用字）
  if (/^(佛曰|如是我闻)\s*[:：]/.test(s)) return { name: "与佛论禅 / 佛曰密文", op: "buddha" };
  // 中文乱码（UTF-8 被当 Latin-1/GBK 解）
  if (/[ÃÂ][\u0080-\u00bf]|â€|ã€|ï¼/.test(s.slice(0, 200))) return { name: "编码错位乱码", op: "mojibake-fix" };
  if (/flag\s*\{/i.test(s)) return { name: "已含 flag 明文", op: null };
  return null;
}

/* ---------------- 统一识别入口 ---------------- */
/**
 * 识别一份文件。
 * @param {Uint8Array} bytes 文件字节
 * @param {string} name 文件名（用于扩展名兜底与显示）
 * @returns {{
 *   kind:string, label:string, ops:string[], isText:boolean, textReason:string,
 *   encoding:string, text:string, hint:object|null, headHex:string, size:number, ext:string
 * }}
 */
export function detectFile(bytes, name = "") {
  const size = bytes ? bytes.length : 0;
  const ext = (String(name).match(/\.([A-Za-z0-9]{1,8})$/) || [, ""])[1].toLowerCase();
  const magic = classifyByMagic(bytes);
  const probe = probeText(bytes);
  const decoded = bytesToText(bytes);

  let kind = magic ? magic.kind : (probe.isText ? "text" : "unknown");
  let label = magic ? magic.label : (probe.isText ? "纯文本" : "未知二进制");
  let ops = magic ? magic.ops.slice() : (probe.isText ? ["text-stats", "auto-solve"] : ["file-identify", "strings", "entropy-scan", "hexview"]);

  // 文本内容若像密文，优先给解题而不是统计
  let hint = null;
  if (probe.isText) {
    hint = hintText(decoded.text);
    if (hint && hint.op) ops = ["auto-solve", hint.op, ...ops.filter((o) => o !== "auto-solve")];
    else if (hint && !hint.op) ops = ["text-stats", ...ops.filter((o) => o !== "text-stats")];
    kind = "text";
    label = magic && magic.kind === "unknown" ? label : (probe.reason === "中文文本" ? "纯文本（中文）" : "纯文本");
  }

  return {
    kind,
    label,
    ops: [...new Set(ops)],
    isText: probe.isText,
    textReason: probe.reason,
    encoding: decoded.encoding,
    text: decoded.text,
    hint,
    headHex: headHex(bytes, 16),
    size,
    ext,
  };
}

/** 只取类型标签，供轻量场景使用 */
export function classifyKind(bytes) {
  const m = classifyByMagic(bytes);
  if (m) return m.kind;
  return probeText(bytes).isText ? "text" : "unknown";
}

/* ---------------- 文本友好截断 ---------------- */
/** 文本是否短到可以整段塞进输入框（超过阈值就截断并告知） */
export function clampText(text, max = 2_000_000) {
  const s = String(text || "");
  if (s.length <= max) return { text: s, truncated: false, total: s.length };
  return { text: s.slice(0, max), truncated: true, total: s.length };
}

/** 给界面用的一行摘要 */
export function summarize(d) {
  const bits = [d.label];
  if (d.size) bits.push(`${d.size} B`);
  if (d.isText) bits.push(d.encoding);
  if (d.hint) bits.push(d.hint.name);
  return bits.join(" · ");
}
