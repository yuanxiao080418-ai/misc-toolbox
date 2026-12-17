/*
 * filefmt.js — 文件格式 / 结构：魔数识别、strings、熵分析、内嵌签名扫描（carve）、
 *              hexdump、PE / ELF 头解析、附加数据定位。
 */
import {
  strBytes, bytesStr, hexOf, hexdump, fmtSize, shannonEntropy, concatBytes, printableRatio, esc, looksLikeText,
} from "./util.js";
import { register } from "./registry.js";

/* ---------------- 魔数表 ---------------- */
const MAGICS = [
  { sig: "89504e470d0a1a0a", name: "PNG 图像", ext: "png", mime: "image/png" },
  { sig: "ffd8ff", name: "JPEG 图像", ext: "jpg", mime: "image/jpeg" },
  { sig: "474946383", name: "GIF 图像", ext: "gif", mime: "image/gif" },
  { sig: "424d", name: "BMP 图像", ext: "bmp", mime: "image/bmp" },
  { sig: "52494646", name: "RIFF 容器（WAV/AVI/WEBP）", ext: "riff", mime: "application/octet-stream" },
  { sig: "49492a00", name: "TIFF 图像（小端）", ext: "tif", mime: "image/tiff" },
  { sig: "4d4d002a", name: "TIFF 图像（大端）", ext: "tif", mime: "image/tiff" },
  { sig: "25504446", name: "PDF 文档", ext: "pdf", mime: "application/pdf" },
  { sig: "504b0304", name: "ZIP 归档（含 docx/xlsx/apk/jar）", ext: "zip", mime: "application/zip" },
  { sig: "504b0506", name: "ZIP 空归档 / 中央目录结尾", ext: "zip", mime: "application/zip" },
  { sig: "504b0708", name: "ZIP 分卷 / 追加块", ext: "zip", mime: "application/zip" },
  { sig: "526172211a07", name: "RAR 归档 v4", ext: "rar", mime: "application/vnd.rar" },
  { sig: "526172211a070100", name: "RAR 归档 v5", ext: "rar", mime: "application/vnd.rar" },
  { sig: "377abcaf271c", name: "7-Zip 归档", ext: "7z", mime: "application/x-7z-compressed" },
  { sig: "1f8b08", name: "GZIP 压缩", ext: "gz", mime: "application/gzip" },
  { sig: "425a68", name: "BZIP2 压缩", ext: "bz2", mime: "application/x-bzip2" },
  { sig: "fd377a585a00", name: "XZ 压缩", ext: "xz", mime: "application/x-xz" },
  { sig: "28b52ffd", name: "Zstandard 压缩", ext: "zst", mime: "application/zstd" },
  { sig: "7f454c46", name: "ELF 可执行", ext: "elf", mime: "application/x-elf" },
  { sig: "4d5a", name: "PE / DOS 可执行", ext: "exe", mime: "application/vnd.microsoft.portable-executable" },
  { sig: "cafebabe", name: "Java class / Mach-O fat", ext: "class", mime: "application/java-vm" },
  { sig: "6465780a", name: "Android DEX", ext: "dex", mime: "application/x-dex" },
  { sig: "7b5c727466", name: "RTF 文档", ext: "rtf", mime: "application/rtf" },
  { sig: "d0cf11e0a1b11ae1", name: "OLE2 复合文档（doc/xls/ppt）", ext: "doc", mime: "application/msword" },
  { sig: "4f676753", name: "OGG 音频", ext: "ogg", mime: "audio/ogg" },
  { sig: "664c6143", name: "FLAC 音频", ext: "flac", mime: "audio/flac" },
  { sig: "494433", name: "MP3（ID3 标签）", ext: "mp3", mime: "audio/mpeg" },
  { sig: "fff1", name: "AAC 音频", ext: "aac", mime: "audio/aac" },
  { sig: "1a45dfa3", name: "Matroska / WebM", ext: "mkv", mime: "video/x-matroska" },
  { sig: "000001ba", name: "MPEG-PS", ext: "mpg", mime: "video/mpeg" },
  { sig: "3026b2758e66cf11", name: "ASF / WMV", ext: "wmv", mime: "video/x-ms-wmv" },
  { sig: "4d546864", name: "MIDI", ext: "mid", mime: "audio/midi" },
  { sig: "0000000c6a5020200d0a870a", name: "JPEG 2000", ext: "jp2", mime: "image/jp2" },
  { sig: "53445058", name: "Sony DSD", ext: "dff", mime: "audio/x-dff" },
  { sig: "2321414d52", name: "AMR 音频", ext: "amr", mime: "audio/amr" },
  { sig: "70617231", name: "Apache Parquet", ext: "parquet", mime: "application/octet-stream" },
  { sig: "4e45531a", name: "NES ROM", ext: "nes", mime: "application/octet-stream" },
  { sig: "534e4553", name: "SNES ROM", ext: "smc", mime: "application/octet-stream" },
  { sig: "4d534346", name: "CAB 压缩", ext: "cab", mime: "application/vnd.ms-cab-compressed" },
  { sig: "49536328", name: "Windows 快捷方式 LNK", ext: "lnk", mime: "application/octet-stream" },
  { sig: "52656766", name: "Windows 注册表 hive (regf)", ext: "dat", mime: "application/octet-stream" },
  { sig: "454c4646", name: "Windows 事件日志 EVTX? (ElfFile)", ext: "evtx", mime: "application/octet-stream" },
  { sig: "4c69", name: "SQLite (Li)", ext: "sqlite", mime: "application/vnd.sqlite3" },
  { sig: "377f0682", name: "Tor 数据", ext: "tor", mime: "application/octet-stream" },
];

function magicOf(bytes) {
  const head = hexOf(bytes.subarray(0, 16));
  let best = null;
  for (const m of MAGICS) if (head.startsWith(m.sig)) { if (!best || m.sig.length > best.sig.length) best = m; }
  if (!best) {
    const h4 = hexOf(bytes.subarray(0, 4));
    if (h4 === "53514c69" || h4 === "53516c69") best = { name: "SQLite 数据库", ext: "sqlite", mime: "application/vnd.sqlite3" };
  }
  return best;
}

function trailingInfo(bytes) {
  const notes = [];
  // ZIP 中央目录结尾定位：真实末尾应由 EOCD 结束
  const zipEnd = findLast(bytes, [0x50, 0x4b, 0x05, 0x06]);
  if (zipEnd >= 0 && zipEnd + 22 <= bytes.length) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const commentLen = dv.getUint16(zipEnd + 20, true);
    const end = zipEnd + 22 + commentLen;
    if (end < bytes.length) notes.push(`ZIP 在 0x${end.toString(16)} 结束，之后有 ${bytes.length - end} 字节附加数据`);
  }
  const iend = findLast(bytes, [0x49, 0x45, 0x4e, 0x44]);
  if (iend >= 0 && iend + 8 <= bytes.length) {
    const end = iend + 8;
    if (end < bytes.length) notes.push(`PNG IEND 在 0x${end.toString(16)} 结束，之后有 ${bytes.length - end} 字节附加数据`);
  }
  const eoi = findLast(bytes, [0xff, 0xd9]);
  if (eoi >= 0 && bytes[0] === 0xff && bytes[1] === 0xd8 && eoi + 2 < bytes.length) {
    notes.push(`JPEG EOI 在 0x${(eoi + 2).toString(16)} 结束，之后有 ${bytes.length - eoi - 2} 字节（可能是隐写 payload）`);
  }
  return notes;
}

function findLast(bytes, pat) {
  outer: for (let i = bytes.length - pat.length; i >= 0; i--) {
    for (let j = 0; j < pat.length; j++) if (bytes[i + j] !== pat[j]) continue outer;
    return i;
  }
  return -1;
}

register({
  id: "file-identify",
  cat: "filefmt",
  name: "文件类型识别",
  desc: "魔数判定真实类型（不信扩展名），给大小/熵/可打印率，并检测 PNG/ZIP/JPEG 尾部附加数据。",
  tags: ["hot", "forensic"],
  kind: "file",
  runFile: async (bytes, p, ctx) => {
    const m = magicOf(bytes);
    const ent = shannonEntropy(bytes.subarray(0, Math.min(bytes.length, 262144)));
    const notes = trailingInfo(bytes);
    const head = bytes.subarray(0, 64);
    return {
      text: [
        `文件 ${ctx.name || ""}  ${fmtSize(bytes.length)}`,
        `真实类型：${m ? m.name + "（." + m.ext + "）" : "未知（无匹配魔数）"}`,
        `前 16 字节：${hexOf(head.subarray(0, 16))}`,
        `ASCII 前 64：${bytesStr(head).replace(/[^\x20-\x7e]/g, "·")}`,
        `熵 ${ent.toFixed(3)} bit/byte　可打印率 ${(printableRatio(bytes) * 100).toFixed(1)}%`,
        "",
        notes.length ? "尾部检查：\n· " + notes.join("\n· ") : "尾部检查：未发现常见附加数据",
        "",
        "下一步建议：",
        m && m.ext === "png" ? "  → 「PNG 块解析」「LSB 提取」「位平面视图」" :
        m && (m.ext === "jpg" || m.ext === "jpeg") ? "  → 「JPEG 结构与 EXIF」「steghide 提取」" :
        m && m.ext === "gif" ? "  → 「GIF 帧提取」" :
        m && m.ext === "zip" ? "  → 「ZIP 结构 / 伪加密」「ZIP 字典爆破」" :
        m && m.ext === "pdf" ? "  → 「PDF 结构 / 内嵌对象」" :
        m && (m.ext === "wav" || m.ext === "mp3") ? "  → 「音频频谱图」「音频 LSB」" :
        "  → 「内嵌文件雕刻」「strings 提取」",
      ].join("\n"),
    };
  },
});

register({
  id: "strings",
  cat: "filefmt",
  name: "strings 字符串提取",
  desc: "提取可打印 ASCII、UTF-16LE（Windows 程序常用）与 UTF-8 中文串，可按关键字过滤、给偏移。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [
    { key: "min", label: "最短长度", type: "number", default: 4 },
    { key: "utf16", label: "同时扫 UTF-16LE", type: "bool", default: true },
    { key: "kw", label: "关键字过滤", type: "text", default: "" },
    { key: "limit", label: "最多输出条数", type: "number", default: 400 },
  ],
  runFile: async (bytes, p) => {
    const min = Math.max(2, Number(p.min) || 4);
    const found = [];
    let cur = "", start = 0;
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      if (b >= 32 && b < 127) { if (!cur) start = i; cur += String.fromCharCode(b); }
      else { if (cur.length >= min) found.push({ off: start, s: cur }); cur = ""; }
    }
    if (cur.length >= min) found.push({ off: start, s: cur });
    if (p.utf16) {
      let c2 = "", st2 = 0;
      for (let i = 0; i + 1 < bytes.length; i += 2) {
        const lo = bytes[i], hi = bytes[i + 1];
        if (hi === 0 && lo >= 32 && lo < 127) { if (!c2) st2 = i; c2 += String.fromCharCode(lo); }
        else { if (c2.length >= min) found.push({ off: st2, s: c2, u16: true }); c2 = ""; }
      }
      if (c2.length >= min) found.push({ off: st2, s: c2, u16: true });
    }
    let list = found.sort((a, b) => a.off - b.off);
    if (p.kw) { try { const re = new RegExp(p.kw, "i"); list = list.filter((x) => re.test(x.s)); } catch {} }
    const limit = Number(p.limit) || 400;
    const shown = list.slice(0, limit);
    return {
      text: `共 ${list.length} 条（显示 ${shown.length}）\n\n` + shown.map((x) => `0x${x.off.toString(16).padStart(6, "0")}${x.u16 ? "u" : " "} ${x.s}`).join("\n") +
        (list.length > shown.length ? `\n… 其余 ${list.length - shown.length} 条已省略，请调高上限或用关键字过滤` : ""),
    };
  },
});

register({
  id: "entropy-scan",
  cat: "filefmt",
  name: "区块熵图（binwalk 式）",
  desc: "按 1 KiB 窗口算熵并画条形图：压缩/加密段接近 8.0，文本段低，交界处就是隐写/嵌入文件的边界。",
  kind: "file",
  params: [{ key: "win", label: "窗口大小", type: "number", default: 1024 }],
  runFile: async (bytes, p) => {
    const win = Math.max(64, Number(p.win) || 1024);
    const bars = [];
    let maxIdx = 0;
    for (let off = 0; off < bytes.length; off += win) {
      const slice = bytes.subarray(off, Math.min(off + win, bytes.length));
      const e = shannonEntropy(slice);
      bars.push({ off, e });
    }
    const lines = bars.map((b, i) => {
      const n = Math.round(b.e / 8 * 40);
      return `0x${b.off.toString(16).padStart(8, "0")} ${"█".repeat(n)}${"·".repeat(40 - n)} ${b.e.toFixed(2)}`;
    });
    const high = bars.filter((b) => b.e > 7.5).length;
    return {
      text: `窗口 ${win} B，共 ${bars.length} 个窗口，高熵窗口 ${high} 个\n` +
        `文件总熵 ${shannonEntropy(bytes).toFixed(3)}\n\n` + lines.slice(0, 400).join("\n") +
        (bars.length > 400 ? `\n… 省略 ${bars.length - 400} 行（可调大窗口）` : ""),
    };
  },
});

/* ---------------- 内嵌签名雕刻 ---------------- */
/* 只认魔数会在内存镜像里刷出成百上千个假头：每个类型补一个结构自检。
 * 返回 false 的命中一律丢弃，避免把几十 MB 随机字节切成「png」。 */
const be32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const le16 = (b, o) => b[o] | (b[o + 1] << 8);

const CARVE_CHECK = {
  // PNG：紧跟 12 字节必须是 IHDR，且宽高在合理区间
  png: (b, o) => b[o + 12] === 0x49 && b[o + 13] === 0x48 && b[o + 14] === 0x44 && b[o + 15] === 0x52 &&
    be32(b, o + 16) > 0 && be32(b, o + 16) <= 30000 && be32(b, o + 20) > 0 && be32(b, o + 20) <= 30000,
  // GIF：GIF87a / GIF89a + 宽高非零
  gif: (b, o) => b[o + 3] === 0x38 && (b[o + 4] === 0x37 || b[o + 4] === 0x39) && b[o + 5] === 0x61 &&
    le16(b, o + 6) > 0 && le16(b, o + 8) > 0,
  // JPEG：FFD8FF 后紧跟的是段标记（DQT/DHT/SOF/APPn）
  jpg: (b, o) => b[o + 3] >= 0xc0 && b[o + 3] <= 0xfe,
  // ZIP：压缩方法合法 + 文件名长度合理
  zip: (b, o) => {
    const m = le16(b, o + 8), nl = le16(b, o + 26);
    return nl > 0 && nl <= 255 && [0, 8, 9, 12, 14, 93, 95, 98, 99].includes(m);
  },
  rar: (b, o) => b[o + 6] === 0x00 || b[o + 6] === 0x01,
  gzip: (b, o) => b[o + 3] === 0x00 || b[o + 3] === 0x08,
  wav: (b, o) => b[o + 8] === 0x57 && b[o + 9] === 0x41 && b[o + 10] === 0x56 && b[o + 11] === 0x45,
  pdf: (b, o) => b[o + 4] === 0x2d && b[o + 5] >= 0x31 && b[o + 5] <= 0x32,
};

const CARVE_SIGS = [
  { name: "png", sig: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], end: [0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82] },
  { name: "jpg", sig: [0xff, 0xd8, 0xff], end: [0xff, 0xd9] },
  { name: "gif", sig: [0x47, 0x49, 0x46, 0x38], end: [0x3b] },
  { name: "zip", sig: [0x50, 0x4b, 0x03, 0x04], end: [0x50, 0x4b, 0x05, 0x06] },
  { name: "pdf", sig: [0x25, 0x50, 0x44, 0x46], end: null },
  { name: "rar", sig: [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07], end: null },
  { name: "7z", sig: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], end: null },
  { name: "gzip", sig: [0x1f, 0x8b, 0x08], end: null },
  { name: "elf", sig: [0x7f, 0x45, 0x4c, 0x46], end: null },
  { name: "wav", sig: [0x52, 0x49, 0x46, 0x46], end: null },
];

register({
  id: "carve",
  cat: "filefmt",
  name: "内嵌文件雕刻（binwalk）",
  desc: "全文扫描常见文件头，列出偏移与大小，并把每个内嵌文件单独抠出来供下载（附加数据、套娃题神器）。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [
    { key: "minSize", label: "最小导出字节", type: "number", default: 256 },
    { key: "types", label: "类型过滤（逗号分隔，空=全部）", type: "text", default: "" },
  ],
  runFile: async (bytes, p) => {
    const allow = p.types ? p.types.split(",").map((s) => s.trim().toLowerCase()) : null;
    const hits = [];
    for (const t of CARVE_SIGS) {
      if (allow && !allow.includes(t.name)) continue;
      let idx = 0;
      const chk = CARVE_CHECK[t.name];
      while ((idx = indexOfSeq(bytes, t.sig, idx)) >= 0) {
        if (!chk || chk(bytes, idx)) hits.push({ type: t.name, off: idx });
        idx += t.sig.length;
      }
    }
    hits.sort((a, b) => a.off - b.off);
    // 计算每个 hit 的范围：到下一个 hit 或按结束标记
    const files = [];
    const rows = [];
    let unclosed = 0;
    for (let i = 0; i < hits.length; i++) {
      const h = hits[i];
      if (i === 0 && h.off === 0) { rows.push(`0x000000  ${h.type}（就是文件本身）`); continue; }
      const nextOff = i + 1 < hits.length ? hits[i + 1].off : bytes.length;
      let end = nextOff;
      const sigDef = CARVE_SIGS.find((s) => s.name === h.type);
      if (sigDef && sigDef.end) {
        const upper = Math.min(bytes.length, h.off + 32 * 1024 * 1024);
        const e = indexOfSeq(bytes.subarray(0, upper), sigDef.end, h.off + sigDef.sig.length);
        if (e >= 0 && e < nextOff) end = e + sigDef.end.length;
        else { unclosed++; continue; }   // 32 MB 内没有结束标记 → 假头，丢弃
      }
      const size = end - h.off;
      if (size < (Number(p.minSize) || 256)) continue;
      const part = bytes.subarray(h.off, end);
      rows.push(`0x${h.off.toString(16).padStart(6, "0")}  ${h.type.padEnd(5)} ${fmtSize(size)}`);
      files.push({ name: `carved_${h.off.toString(16)}.${h.type}`, mime: "application/octet-stream", bytes: part });
    }
    if (!rows.length) {
      return {
        text: "未扫描到结构有效的内嵌文件头。" +
          (unclosed ? `（另有 ${unclosed} 处魔数命中但 32 MB 内没有结束标记，判为随机数据里的假头，已丢弃）` : "") +
          "\n可改「类型过滤」扩大范围，或先用「区块熵图」看有没有高熵段。",
      };
    }
    return {
      text: `扫描到 ${files.length} 个可导出内嵌文件：\n\n` + rows.join("\n") +
        (unclosed ? `\n\n（丢弃 ${unclosed} 处只有魔数、没有结束标记的假头）` : "") +
        "\n\n已生成下载项；抠出来后用「文件类型识别」逐个看。",
      files,
    };
  },
});

function indexOfSeq(bytes, seq, from = 0) {
  outer: for (let i = from; i + seq.length <= bytes.length; i++) {
    for (let j = 0; j < seq.length; j++) if (bytes[i + j] !== seq[j]) continue outer;
    return i;
  }
  return -1;
}

register({
  id: "hexview",
  cat: "filefmt",
  name: "十六进制查看",
  desc: "带偏移与 ASCII 的 hexdump，可指定起始偏移与长度（核对文件头、改字节前后对照）。",
  kind: "file",
  params: [
    { key: "off", label: "起始偏移（hex 可加 0x）", type: "text", default: "0" },
    { key: "len", label: "读取长度", type: "number", default: 2048 },
  ],
  runFile: async (bytes, p) => {
    const off = /^0x/i.test(String(p.off)) ? parseInt(String(p.off), 16) : parseInt(String(p.off), 10) || 0;
    const len = Math.min(Number(p.len) || 2048, 1 << 20);
    const slice = bytes.subarray(off, off + len);
    return { text: `偏移 0x${off.toString(16)} 起 ${slice.length} 字节\n\n` + hexdump(slice, len) };
  },
});

/* 010 Editor 式核心：按偏移改字节并导出新文件（二进制模板等进阶留在桌面软件） */
function parseHexPatch(s) {
  const clean = String(s || "").replace(/0x/gi, "").replace(/[^0-9a-fA-F]/g, "");
  if (!clean.length) return new Uint8Array(0);
  if (clean.length % 2) throw new Error("十六进制字节串长度必须为偶数（两字符一字节）");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

register({
  id: "hex-patch",
  cat: "filefmt",
  name: "十六进制修补 / 改字节",
  desc: "按偏移写入十六进制字节或文本，导出修补后的新文件并展示改动前后对照（改文件头、宽高、CRC、伪加密位等核心操作）。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [
    { key: "off", label: "起始偏移（0x 开头按十六进制，纯数字按十进制）", type: "text", default: "0" },
    { key: "hex", label: "写入字节（十六进制，空格分隔，如 00 00 00 01）", type: "text", default: "" },
    { key: "ascii", label: "或写入文本（hex 为空时生效）", type: "text", default: "" },
  ],
  runFile: async (bytes, p) => {
    const rawOff = String(p.off ?? "").trim();
    let off = 0;
    if (rawOff) {
      if (/^0x/i.test(rawOff)) off = parseInt(rawOff, 16);
      else if (/^[0-9]+$/.test(rawOff)) off = parseInt(rawOff, 10);
      else if (/^[0-9a-fA-F]+$/.test(rawOff)) off = parseInt(rawOff, 16);
      else off = NaN;
    }
    if (!Number.isFinite(off) || off < 0) throw new Error("偏移不合法：" + rawOff);
    let patch = parseHexPatch(p.hex);
    if (!patch.length && p.ascii) patch = strBytes(String(p.ascii));
    if (!patch.length) throw new Error("没有要写入的字节：请填写十六进制字节串（如 00 00 00 01）或文本。");
    if (off > bytes.length + 0x100000) throw new Error(`偏移 0x${off.toString(16)} 超出文件末尾太多（文件 ${bytes.length} 字节）`);
    const end = Math.max(bytes.length, off + patch.length);
    const out = new Uint8Array(end);
    out.set(bytes, 0);
    out.set(patch, off);
    const from = Math.floor(off / 16) * 16;
    const to = Math.min(end, Math.ceil((off + patch.length) / 16) * 16);
    const before = bytes.subarray(from, Math.min(bytes.length, to));
    const after = out.subarray(from, Math.min(out.length, to));
    const grew = out.length - bytes.length;
    return {
      text: [
        `偏移 0x${off.toString(16)} 起写入 ${patch.length} 字节：${hexOf(patch, " ")}`,
        `文件大小 ${bytes.length} → ${out.length} 字节${grew ? `（尾部补零扩展 ${grew} 字节）` : ""}`,
        "",
        `修改前（基址 0x${from.toString(16)}）：`,
        hexdump(before, 256),
        "",
        `修改后（基址 0x${from.toString(16)}）：`,
        hexdump(after, 256),
        "",
        "已生成修补文件可下载；若改动跨结构（如宽高 / CRC），请再用对应校验或结构操作复核。",
      ].join("\n"),
      files: [{ name: "patched.bin", mime: "application/octet-stream", bytes: out }],
    };
  },
});

/* ---------------- PE / ELF ---------------- */
register({
  id: "pe-info",
  cat: "filefmt",
  name: "PE 头解析",
  desc: "解析 MZ/PE 头：机器类型、节区表、时间戳、入口点、是否 .NET、是否疑似加壳（节名/熵）、Overlay 大小。",
  kind: "file",
  runFile: async (bytes) => {
    if (bytes[0] !== 0x4d || bytes[1] !== 0x5a) throw new Error("不是 PE（缺 MZ）");
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const peOff = dv.getUint32(0x3c, true);
    if (bytesStr(bytes.subarray(peOff, peOff + 4)) !== "PE\0\0") throw new Error("e_lfanew 处不是 PE 签名");
    const machine = dv.getUint16(peOff + 4, true);
    const numSec = dv.getUint16(peOff + 6, true);
    const tstamp = dv.getUint32(peOff + 8, true);
    const optSize = dv.getUint16(peOff + 20, true);
    const chars = dv.getUint16(peOff + 22, true);
    const optOff = peOff + 24;
    const magic = dv.getUint16(optOff, true);
    const entry = dv.getUint32(optOff + 16, true);
    const imageBase = magic === 0x20b ? Number(dv.getBigUint64(optOff + 24, true)) : dv.getUint32(optOff + 28, true);
    const secOff = optOff + optSize;
    const MACH = { 0x14c: "x86 (32)", 0x8664: "x64", 0x1c0: "ARM", 0xaa64: "ARM64" };
    const rows = [
      `机器 ${MACH[machine] || "0x" + machine.toString(16)}　节区 ${numSec}　特征 0x${chars.toString(16)}`,
      `编译时间 ${new Date(tstamp * 1000).toISOString()}（UTC，可被伪造）`,
      `入口 RVA 0x${entry.toString(16)}　ImageBase 0x${imageBase.toString(16)}`,
      `可选头 magic ${magic === 0x20b ? "PE32+" : "PE32"}${(dv.getUint32(optOff + 208, true) ? "　疑似 .NET (CLR 目录非 0)" : "")}`,
      "",
      "节区表：",
    ];
    const secs = [];
    for (let i = 0; i < numSec; i++) {
      const o = secOff + i * 40;
      const name = bytesStr(bytes.subarray(o, o + 8)).replace(/\0/g, "");
      const vsize = dv.getUint32(o + 8, true);
      const vaddr = dv.getUint32(o + 12, true);
      const rawSize = dv.getUint32(o + 16, true);
      const rawPtr = dv.getUint32(o + 20, true);
      const ch = dv.getUint32(o + 36, true);
      const data = bytes.subarray(rawPtr, rawPtr + rawSize);
      const ent = data.length ? shannonEntropy(data) : 0;
      secs.push({ name, vsize, vaddr, rawSize, rawPtr, ch, ent });
      rows.push(`  ${name.padEnd(8)} VA 0x${vaddr.toString(16).padStart(8, "0")} VSize 0x${vsize.toString(16).padStart(6, "0")} Raw 0x${rawSize.toString(16).padStart(6, "0")} 熵 ${ent.toFixed(2)}  ${ent > 7.2 ? "← 高熵，疑似加壳/加密" : ""}`);
    }
    const maxEnd = secs.reduce((m, s) => Math.max(m, s.rawPtr + s.rawSize), 0);
    if (maxEnd < bytes.length) rows.push(`\nOverlay：0x${maxEnd.toString(16)} 之后 ${fmtSize(bytes.length - maxEnd)}（附加数据/安装包/隐写载体）`);
    const susp = secs.filter((s) => s.ent > 7.2).map((s) => s.name);
    if (susp.length) rows.push(`可疑高熵节：${susp.join(", ")} → UPX/VMProtect/Themida 常见；先试 upx -d。`);
    return { text: rows.join("\n") };
  },
});

register({
  id: "elf-info",
  cat: "filefmt",
  name: "ELF 头解析",
  desc: "解析 ELF class/字节序/类型/机器/入口，列节区名与大小（快看是否 strip / 是否藏了大段数据）。",
  kind: "file",
  runFile: async (bytes) => {
    if (bytes[0] !== 0x7f || bytesStr(bytes.subarray(1, 4)) !== "ELF") throw new Error("不是 ELF");
    const is64 = bytes[4] === 2;
    const le = bytes[5] === 1;
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const u16 = (o) => dv.getUint16(o, le), u32 = (o) => dv.getUint32(o, le);
    const u64 = (o) => Number(dv.getBigUint64(o, le));
    const type = u16(16);
    const machine = u16(18);
    const entry = is64 ? u64(24) : u32(24);
    const shOff = is64 ? u64(40) : u32(32);
    const shNum = u16(is64 ? 60 : 48);
    const shStrIdx = u16(is64 ? 62 : 50);
    const MACH = { 3: "x86", 62: "x86-64", 40: "ARM", 183: "ARM64", 243: "RISC-V" };
    const TYPE = { 1: "REL 可重定位", 2: "EXEC 可执行", 3: "DYN 共享库/PIE", 4: "CORE 转储" };
    const rows = [`${is64 ? "ELF64" : "ELF32"} ${le ? "小端" : "大端"}　${TYPE[type] || type}　${MACH[machine] || machine}　入口 0x${entry.toString(16)}`];
    if (shOff && shNum) {
      const secRows = [];
      const strTabOff = is64 ? u64(shOff + shStrIdx * 64 + 24) : u32(shOff + shStrIdx * 40 + 16);
      for (let i = 0; i < shNum; i++) {
        const base = is64 ? shOff + i * 64 : shOff + i * 40;
        const nameOff = u32(base);
        const st = bytes.indexOf(0, strTabOff + nameOff);
        const name = bytesStr(bytes.subarray(strTabOff + nameOff, st < 0 ? strTabOff + nameOff + 16 : st));
        const size = is64 ? u64(base + 32) : u32(base + 20);
        if (size > 0) secRows.push(`${name.padEnd(18)} ${fmtSize(size)}`);
      }
      rows.push("", "节区：", ...secRows.slice(0, 40));
    }
    if (findLast(bytes, [0x55, 0x50, 0x58, 0x21]) >= 0) rows.push("\n⚠ 发现 UPX! 标记 → 很可能是 UPX 壳，试 upx -d。");
    return { text: rows.join("\n") };
  },
});

/* ---------------- SVG 隐藏内容扫描（PCTF2025「看不见的答案」一类） ---------------- */
register({
  id: "svg-scan",
  cat: "filefmt",
  name: "SVG 隐藏内容扫描",
  desc: "把 SVG 当文本拆开看：注释、metadata、script、隐藏元素（display:none / opacity:0 / font-size:0）、内嵌 data URI、超长路径、id 与 class 里的可疑串，一次列全。",
  tags: ["stego", "hot"],
  kind: "file",
  runFile: (bytes) => {
    const raw = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    const out = [];
    const add = (t) => out.push(t);
    const section = (title, items) => {
      if (!items.length) return;
      out.push("", `【${title}】${items.length} 项`);
      items.slice(0, 28).forEach((x, i) => out.push(`  ${i + 1}. ${x}`));
      if (items.length > 28) out.push(`  …另有 ${items.length - 28} 项`);
    };

    add(`大小 ${fmtSize(bytes.length)} ｜ ${/<svg[\s>]/i.test(raw) ? "含 <svg> 根元素" : "⚠ 未发现 <svg> 根，可能不是 SVG 或已压缩"}`);
    add(`XML 声明 ${/^\s*<\?xml/i.test(raw) ? "有" : "无"} ｜ 换行风格 ${raw.includes("\r\n") ? "CRLF" : "LF"} ｜ 非 ASCII 字符 ${(raw.match(/[^\x00-\x7f]/g) || []).length} 个`);

    const comments = [...raw.matchAll(/<!--([\s\S]*?)-->/g)].map((m) => m[1].trim()).filter(Boolean);
    const metas = [...raw.matchAll(/<(metadata|title|desc|script|style)[^>]*>([\s\S]*?)<\/\1>/gi)]
      .map((m) => `<${m[1]}> ${m[2].replace(/\s+/g, " ").trim().slice(0, 160)}`)
      .filter((s) => s.length > 12);
    const hideRules = [
      ["display:none", /display\s*[:=]\s*["']?none/gi],
      ["visibility:hidden", /visibility\s*[:=]\s*["']?hidden/gi],
      ["opacity:0", /opacity\s*[:=]\s*["']?0(?![.\d])/gi],
      ["fill-opacity:0", /fill-opacity\s*[:=]\s*["']?0(?![.\d])/gi],
      ["font-size:0", /font-size\s*[:=]\s*["']?0(?![.\d])/gi],
    ].map(([name, re]) => ({ name, n: (raw.match(re) || []).length })).filter((x) => x.n > 0)
      .map((x) => `${x.name} × ${x.n}`);
    const duris = [...raw.matchAll(/data:([\w.+-]+\/[\w.+-]+);base64,([A-Za-z0-9+/=\s]{16,})/gi)].map((m) => {
      const b64 = m[2].replace(/\s+/g, "");
      let head = "?";
      try {
        const bin = atob(b64.slice(0, 64).padEnd(Math.ceil(b64.slice(0, 64).length / 4) * 4, "="));
        head = [...bin].slice(0, 8).map((c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join(" ");
      } catch { head = "(base64 解码失败)"; }
      return `${m[1]} ${b64.length} 字符，头字节 ${head}`;
    });
    const longPaths = [...raw.matchAll(/\sd\s*=\s*"([^"]{120,})"/gi)]
      .map((m) => `${m[1].length} 字符：${m[1].slice(0, 56)}…`);
    const ids = [...new Set([...raw.matchAll(/\b(?:id|class|aria-label|data-[a-z-]{2,20})\s*=\s*"([^"]{2,120})"/gi)].map((m) => m[1]))];
    const texts = [...raw.matchAll(/<text[^>]*>([\s\S]*?)<\/text>/gi)]
      .map((m) => m[1].replace(/<[^>]*>/g, "").replace(/\s+/g, " ").trim()).filter(Boolean);
    const zw = (raw.match(/[\u200b-\u200f\u202a-\u202e\u2060\ufeff\u00ad]/g) || []).length;

    section("注释", comments);
    section("metadata / title / desc / script / style", metas);
    section("隐藏元素特征", hideRules);
    section("内嵌 data URI", duris);
    section("超长 path", longPaths);
    section("id / class / aria-label / data-*", ids);
    section("text 节点文字", texts);
    out.push("", `零宽与软连字符 ${zw} 个${zw ? " —— 有，先去「零宽字符」操作提取" : ""}`);

    if (out.length <= 3) {
      out.push("", "没有命中注释、metadata、隐藏属性或 data URI。下一步：",
        "1. 用「文件格式 → strings」或 hexdump 看 <svg> 前后的附加字节（有些题把 zip 追加在根元素之后）；",
        "2. 把 path 的 d 属性当坐标数列看，异常大的坐标常被用来藏比特；",
        "3. 若 svg 是 base64 内嵌在 html 里，先解 base64 再回到这里。");
    } else {
      out.push("", "命中项已按类列出。注释、metadata、id 里的短串优先当密码或 flag 试；隐藏元素里的 text 往往是真正被「抹掉」的答案。");
    }
    return { text: out.join("\n") };
  },
});
