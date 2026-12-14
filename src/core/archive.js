/*
 * archive.js — 压缩 / 归档：ZIP 结构解析、伪加密检测与修复、条目解压、
 *              ZipCrypto 字典爆破、RAR/7z 识别与口令破解指引。
 */
import {
  strBytes, bytesStr, hexOf, crc32, CRC_TABLE, inflateRaw, fmtSize, concatBytes, printableRatio, bytePreview,
} from "./util.js";
import { register } from "./registry.js";

/* ---------------- ZIP 解析 ---------------- */
function findEocd(bytes) {
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 65558); i--) {
    if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 0x05 && bytes[i + 3] === 0x06) return i;
  }
  return -1;
}

export function parseZip(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const eocd = findEocd(bytes);
  if (eocd < 0) throw new Error("找不到 ZIP 中央目录结尾（EOCD）—— 可能不是 ZIP 或被截断");
  const count = dv.getUint16(eocd + 10, true);
  const cdSize = dv.getUint32(eocd + 12, true);
  const cdOff = dv.getUint32(eocd + 16, true);
  const commentLen = dv.getUint16(eocd + 20, true);
  const comment = bytesStr(bytes.subarray(eocd + 22, eocd + 22 + commentLen));
  const entries = [];
  let p = cdOff;
  for (let i = 0; i < count && p + 46 <= bytes.length; i++) {
    if (!(bytes[p] === 0x50 && bytes[p + 1] === 0x4b && bytes[p + 2] === 0x01 && bytes[p + 3] === 0x02)) break;
    const flags = dv.getUint16(p + 8, true);
    const method = dv.getUint16(p + 10, true);
    const modTime = dv.getUint16(p + 12, true);
    const modDate = dv.getUint16(p + 14, true);
    const crc = dv.getUint32(p + 16, true);
    const compSize = dv.getUint32(p + 20, true);
    const uncompSize = dv.getUint32(p + 24, true);
    const nameLen = dv.getUint16(p + 28, true);
    const extraLen = dv.getUint16(p + 30, true);
    const cmtLen = dv.getUint16(p + 32, true);
    const localOff = dv.getUint32(p + 42, true);
    const name = bytesStr(bytes.subarray(p + 46, p + 46 + nameLen));
    // 本地头
    let encHeadLen = 0, localFlags = 0, dataOff = 0;
    if (localOff + 30 <= bytes.length && bytes[localOff] === 0x50 && bytes[localOff + 1] === 0x4b && bytes[localOff + 2] === 0x03 && bytes[localOff + 3] === 0x04) {
      localFlags = dv.getUint16(localOff + 6, true);
      const lNameLen = dv.getUint16(localOff + 26, true);
      const lExtra = dv.getUint16(localOff + 28, true);
      dataOff = localOff + 30 + lNameLen + lExtra;
      encHeadLen = (localFlags & 1) ? 12 : 0;
    }
    const y = ((modDate >> 9) & 0x7f) + 1980, mo = (modDate >> 5) & 0xf, d = modDate & 0x1f;
    const hh = (modTime >> 11) & 0x1f, mm = (modTime >> 5) & 0x3f, ss = (modTime & 0x1f) * 2;
    entries.push({
      name, flags, localFlags, method, crc, compSize, uncompSize, localOff, dataOff, encHeadLen,
      date: `${y}-${String(mo).padStart(2, "0")}-${String(d).padStart(2, "0")} ${String(hh).padStart(2, "0")}:${String(mm).padStart(2, "0")}:${String(ss).padStart(2, "0")}`,
      encrypted: !!(flags & 1),
    });
    p += 46 + nameLen + extraLen + cmtLen;
  }
  const estimatedEnd = cdOff + cdSize;
  return { entries, comment, cdOff, cdSize, eocd, trailing: bytes.length - (eocd + 22 + commentLen), estimatedEnd };
}

const METHODS = { 0: "store", 8: "deflate", 9: "deflate64", 12: "bzip2", 14: "lzma", 93: "zstd", 99: "AES" };

register({
  id: "zip-structure",
  cat: "archive",
  name: "ZIP 结构 / 伪加密",
  desc: "列出全部条目（方法、标志位、CRC、压缩比、日期），判定「伪加密」（标志位改了但数据没加密）与尾部附加数据。",
  tags: ["hot", "ctf"],
  kind: "file",
  runFile: async (bytes, p, ctx) => {
    const z = parseZip(bytes);
    const rows = z.entries.map((e) => {
      const fake = e.encrypted && !(e.localFlags & 1) ? " ← 伪加密（中央目录置位、本地头未置位）" :
        e.encrypted && e.compSize > 12 && e.uncompSize < e.compSize * 0.98 && e.method === 8 ? " ← 可疑：长度合理但置了加密位" : "";
      return `${e.name}\n    ${METHODS[e.method] || "method" + e.method}  flags=0x${e.flags.toString(16)}  crc=${e.crc.toString(16).padStart(8, "0")}  ${fmtSize(e.compSize)} → ${fmtSize(e.uncompSize)}  ${e.date}${e.encrypted ? "  [加密]" : ""}${fake}`;
    });
    const fakeCount = z.entries.filter((e) => e.encrypted && !(e.localFlags & 1)).length;
    return {
      text: [
        `ZIP：${z.entries.length} 个条目，中央目录 @0x${z.cdOff.toString(16)}，注释 ${z.comment ? JSON.stringify(z.comment) : "无"}`,
        z.trailing > 0 ? `⚠ 文件末尾 EOCD 之后还有 ${z.trailing} 字节附加数据` : "末尾无附加数据",
        fakeCount ? `⚠ 检测到 ${fakeCount} 个伪加密条目 → 用「ZIP 伪加密修复」一键清标志位` : "未发现伪加密",
        "",
        rows.join("\n\n"),
      ].join("\n"),
    };
  },
});

register({
  id: "zip-fake-encrypt-fix",
  cat: "archive",
  name: "ZIP 伪加密修复",
  desc: "把中央目录与本地头的加密标志位（bit 0）清零，重写 CRC 无关字段，直接输出可解压的 zip。",
  tags: ["hot", "ctf"],
  kind: "file",
  runFile: async (bytes) => {
    const z = parseZip(bytes);
    const out = new Uint8Array(bytes);
    const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    let fixed = 0;
    let p = z.cdOff;
    for (const e of z.entries) {
      if (e.flags & 1) { dv.setUint16(p + 8, e.flags & ~1, true); fixed++; }
      if (e.localOff + 30 <= out.length) {
        const lf = dv.getUint16(e.localOff + 6, true);
        if (lf & 1) dv.setUint16(e.localOff + 6, lf & ~1, true);
      }
      const nameLen = dv.getUint16(p + 28, true), extraLen = dv.getUint16(p + 30, true), cmtLen = dv.getUint16(p + 32, true);
      p += 46 + nameLen + extraLen + cmtLen;
    }
    return {
      text: `处理 ${z.entries.length} 个条目，清除加密位 ${fixed} 个。\n${fixed ? "已输出修复文件，解压即可（若仍失败，说明是真加密，改用「ZIP 字典爆破」）。" : "本来就没有加密位，伪加密不成立。"}`,
      files: [{ name: "fixed.zip", mime: "application/zip", bytes: out }],
    };
  },
});

/* ---------------- ZipCrypto ---------------- */
function crcUpdate(crc, b) { return (CRC_TABLE[(crc ^ b) & 0xff] ^ (crc >>> 8)) >>> 0; }

class ZipCrypto {
  constructor(pw) {
    this.k0 = 0x12345678; this.k1 = 0x23456789; this.k2 = 0x34567890;
    for (const ch of pw) this.update(ch.charCodeAt(0) & 255);
  }
  update(c) {
    this.k0 = crcUpdate(this.k0, c);
    this.k1 = (Math.imul((this.k1 + (this.k0 & 255)) >>> 0, 134775813) + 1) >>> 0;
    this.k2 = crcUpdate(this.k2, (this.k1 >>> 24) & 255);
  }
  streamByte() {
    const t = (this.k2 | 2) & 0xffff;
    return ((Math.imul(t, t ^ 1) >>> 8) & 255);
  }
  decrypt(bytes) {
    const out = new Uint8Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) {
      const c = (bytes[i] ^ this.streamByte()) & 255;
      out[i] = c;
      this.update(c);
    }
    return out;
  }
}

function tryPassword(zipBytes, entry, pw) {
  const e = entry;
  if (!e) return { ok: false };
  const start = e.dataOff;
  if (start + 12 > zipBytes.length) return { ok: false };
  const zc = new ZipCrypto(pw);
  const dec = zc.decrypt(zipBytes.subarray(start, start + 12));
  const expect = (e.flags & 8) ? dec[11] : ((e.crc >>> 24) & 255);
  if (dec[11] === expect) return { ok: true, entry: e, password: pw };
  return { ok: false };
}

register({
  id: "zip-crack",
  cat: "crack",
  name: "ZIP 字典爆破（ZipCrypto）",
  desc: "传统 ZipCrypto 加密 ZIP 的口令字典爆破，纯前端逐条校验 12 字节头；命中即解出目标条目。",
  tags: ["ctf", "hot"],
  kind: "file",
  params: [
    { key: "dict", label: "字典（每行一个，可留空用内置常见口令）", type: "textarea", default: "" },
    { key: "entry", label: "目标条目名（空=第一个加密条目）", type: "text", default: "" },
    { key: "max", label: "最多尝试", type: "number", default: 200000 },
  ],
  runFile: async (bytes, p) => {
    const z = parseZip(bytes);
    const target = p.entry ? z.entries.find((e) => e.name === p.entry) : z.entries.find((e) => e.encrypted);
    if (!target) throw new Error("没有加密条目（可能是伪加密，先用「ZIP 伪加密修复」）");
    const builtin = ["123456", "password", "12345678", "admin", "flag", "ctf", "1234", "000000", "111111", "123123",
      "qwerty", "abc123", "1qaz2wsx", "root", "test", "zip", "letmein", "iloveyou", "666666", "888888"];
    let words = p.dict ? p.dict.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) : builtin;
    const max = Number(p.max) || 200000;
    if (words.length > max) words = words.slice(0, max);
    const t0 = performance.now();
    let hit = null;
    for (const w of words) {
      const r = tryPassword(bytes, target, w);
      if (r.ok) { hit = w; break; }
    }
    const ms = (performance.now() - t0).toFixed(0);
    if (!hit) {
      return { text: `尝试 ${words.length} 个口令（${ms} ms）未命中。\n\n建议：\n· 换更大字典（rockyou.txt 前 10 万条先试）\n· 若条目是 AES（method 99），ZipCrypto 爆破无效，需用 bkcrack / 7z2hashcat\n· 若知道明文片段，可试「已知明文攻击（bkcrack）」` };
    }
    // 解出数据
    const comp = bytes.subarray(target.dataOff + target.encHeadLen, target.dataOff + target.compSize);
    const zc = new ZipCrypto(hit);
    zc.decrypt(bytes.subarray(target.dataOff, target.dataOff + 12));
    const plainComp = zc.decrypt(comp);
    let data = plainComp;
    if (target.method === 8) {
      try { data = await inflateRaw(plainComp); } catch (e) { return { text: `口令 ${hit} 命中，但解压失败：${e.message}` }; }
    }
    const preview = bytePreview(data, 4000);
    return {
      text: `口令命中：${hit}（第 ${words.indexOf(hit) + 1}/${words.length} 个，${ms} ms）\n条目 ${target.name} 解出 ${fmtSize(data.length)}\n\n${preview}`,
      files: [{ name: target.name.split("/").pop() || "unzipped.bin", mime: "application/octet-stream", bytes: data }],
    };
  },
});

register({
  id: "zip-extract",
  cat: "archive",
  name: "ZIP 条目解压",
  desc: "不落盘直接解压未加密条目（store/deflate），逐个列出内容并导出；套娃题可连续解。",
  kind: "file",
  params: [
    { key: "only", label: "只解压匹配（子串/正则，空=全部）", type: "text", default: "" },
    { key: "preview", label: "预览字节数", type: "number", default: 2000 },
  ],
  runFile: async (bytes, p) => {
    const z = parseZip(bytes);
    const rows = [], files = [];
    let re = null;
    if (p.only) { try { re = new RegExp(p.only, "i"); } catch { re = null; } }
    for (const e of z.entries) {
      if (e.encrypted) { rows.push(`⛔ ${e.name}（加密，跳过）`); continue; }
      if (re && !re.test(e.name)) continue;
      if (e.name.endsWith("/")) { rows.push(`📁 ${e.name}`); continue; }
      const comp = bytes.subarray(e.dataOff, e.dataOff + e.compSize);
      let data;
      try {
        data = e.method === 0 ? comp : e.method === 8 ? await inflateRaw(comp) : null;
      } catch (err) { rows.push(`✘ ${e.name} 解压失败：${err.message}`); continue; }
      if (!data) { rows.push(`? ${e.name} 方法 ${METHODS[e.method] || e.method} 浏览器不支持，请用 7z/unzip`); continue; }
      const okCrc = crc32(data) === e.crc;
      const prev = bytePreview(data, Number(p.preview) || 2000);
      rows.push(`✔ ${e.name}  ${fmtSize(data.length)}  CRC ${okCrc ? "OK" : "MISMATCH"}${e.method === 0 ? "" : ""}\n    ${prev.replace(/\n/g, "\n    ").slice(0, 600)}`);
      files.push({ name: e.name.split("/").pop() || "file.bin", mime: "application/octet-stream", bytes: data });
    }
    return { text: rows.join("\n\n") || "无匹配条目", files };
  },
});

register({
  id: "archive-guide",
  cat: "archive",
  name: "RAR / 7z 破解指引",
  desc: "识别 RAR/7z 真实类型并生成对应 hashcat / John / bkcrack 命令（浏览器无法直接跑这些算法）。",
  kind: "file",
  runFile: async (bytes) => {
    const head = hexOf(bytes.subarray(0, 8));
    const isRar = head.startsWith("52617221");
    const is7z = head.startsWith("377abcaf271c");
    const isZip = head.startsWith("504b0304") || head.startsWith("504b0506");
    const kind = isRar ? "RAR" : is7z ? "7z" : isZip ? "ZIP" : "未知";
    const lines = [`类型判定：${kind}（头 ${head}，大小 ${fmtSize(bytes.length)}）`];
    if (kind === "RAR") {
      lines.push("", "RAR 破解：", "  rar2john archive.rar > rar.hash", "  john rar.hash --wordlist=rockyou.txt",
        "  # 或 hashcat -m 12500 rar.hash rockyou.txt（RAR3 / -m 13000 为 RAR5）");
    } else if (kind === "7z") {
      lines.push("", "7z 破解：", "  7z2hashcat archive.7z > 7z.hash", "  hashcat -m 11600 7z.hash rockyou.txt");
    } else if (kind === "ZIP") {
      lines.push("", "ZIP 破解：", "  本工具「ZIP 字典爆破」可直接跑（ZipCrypto）；AES 用 zip2john + hashcat -m 13600",
        "  已知明文攻击（伪加密修不好时最有效）：", "  bkcrack -C x.zip -c secret.txt -p plain.txt -o out.zip");
    }
    lines.push("", "提示：伪加密优先用本工具一键修复；真加密再看字典是否命中。",
      "RAR / 7z / 固实 / ZIP-AES 不必装任何工具：本页「全格式解包（内置 7-Zip）」在浏览器里直接解，",
      "口令未知就直接跑「压缩包口令爆破（内置 7-Zip）」。");
    return { text: lines.join("\n") };
  },
});

/* ---------------- 本机 7-Zip（交给服务端解包） ---------------- */
const b64utf8 = (s) => {
  const u = new TextEncoder().encode(String(s || ""));
  let bin = "";
  for (const c of u) bin += String.fromCharCode(c);
  return btoa(bin);
};

function b64Bytes(b64) {
  const bin = atob(b64 || "");
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const MIME_BY_EXT = {
  png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", bmp: "image/bmp",
  webp: "image/webp", wav: "audio/wav", mp3: "audio/mpeg", mp4: "video/mp4",
  txt: "text/plain; charset=utf-8", json: "application/json", xml: "text/xml",
  pdf: "application/pdf", html: "text/html; charset=utf-8", zip: "application/zip",
};

const LOCAL7Z_HELP = `本机 7-Zip 尚未连接，这一项要在本地服务 + 已连接的 7-Zip 下才能跑：

1. 用 Start.py（或 Start-Windows.bat）启动，从 http://127.0.0.1 打开本页；
2. 顶栏「环境」→ 找 7-Zip 行 → 点「连接」；
3. 填 7z.exe 路径（或安装目录），也可点「自动检测」，连上后这一行会显示版本号。

连上之后回到本页重跑即可：RAR / 7z / ZIP / 固实包 / 分卷首卷都能解，加密包在「口令」里填上。

注意：包内已经带了 7-Zip 引擎，RAR / 7z / 固实 / ZIP-AES 用「全格式解包（内置 7-Zip）」
在浏览器里直接解，不需要这条本机通道。这条通道留给超大包（几百 MB）和需要落盘到任意目录的场合。`;

register({
  id: "local-7z",
  cat: "archive",
  name: "本机 7-Zip 解包（超大包备用通道）",
  desc: "把压缩包交给本机 7-Zip 解包（超大包 / 需落盘时用）：RAR、7z、ZIP、固实包、分卷首卷，可带口令。浏览器内可直接用「全格式解包（内置 7-Zip）」，无需本机安装。",
  tags: ["hot", "file"],
  kind: "file",
  params: [
    { key: "pw", label: "口令（加密包才需要）", type: "text", default: "" },
    { key: "only", label: "只列匹配（子串 / 正则，空=全部）", type: "text", default: "" },
  ],
  runFile: async (bytes, p, ctx) => {
    if (location.protocol === "file:") {
      return { text: "纯文件模式（file://）调不到本机 7-Zip。\n\n" + LOCAL7Z_HELP };
    }
    let res;
    try {
      res = await fetch(`${location.origin}/api/7z/extract`, {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-File-Name": b64utf8(ctx?.name || "upload.bin"),
          "X-Archive-Pass": b64utf8(p.pw || ""),
        },
        body: bytes,
      });
    } catch (e) {
      return { text: `连不上本机接口（${e.message}）。\n\n` + LOCAL7Z_HELP };
    }

    const raw = await res.text();
    let d = null;
    try { d = JSON.parse(raw); } catch { /* 非 JSON：多半不是 Start.py 在应答 */ }
    if (!d) {
      return { text: `本机接口返回了非 JSON（HTTP ${res.status}）：\n${raw.slice(0, 400)}\n\n` + LOCAL7Z_HELP };
    }
    if (!d.ok) {
      if (d.needConnect) return { text: LOCAL7Z_HELP };
      const lines = ["✘ " + (d.error || "解包失败")];
      if (d.tool) lines.push(`引擎：${d.tool}`);
      if (d.encrypted) lines.push("该包已加密：在「口令」里填上再跑一次。");
      const tail = (d.log || "").trim().split("\n").slice(-8).join("\n");
      if (tail) lines.push("", "7-Zip 输出（尾部）：", tail);
      return { text: lines.join("\n") };
    }

    const entries = d.entries || [];
    const files = d.files || [];
    let re = null;
    if (p.only) { try { re = new RegExp(p.only, "i"); } catch { re = null; } }

    const dirCount = entries.filter((e) => e.dir).length;
    const lines = [
      `${d.tool} 解包 ${d.archive || ctx?.name || ""}（${fmtSize(d.size || bytes.length)}，` +
      `${d.encrypted ? "加密" : "未加密"}${d.passwordUsed ? "，口令已提供" : ""}）`,
      `条目 ${entries.length} 个：${entries.length - dirCount} 文件 + ${dirCount} 目录；本次解出 ${files.length} 个文件`,
      "",
    ];
    for (const e of entries) {
      if (re && !re.test(e.path)) continue;
      const size = e.dir ? "    DIR  " : fmtSize(e.size).padStart(9);
      const enc = e.encrypted ? "  [加密]" : "";
      const m = e.method ? "  " + e.method : "";
      lines.push(`  ${size}  ${e.path}${e.dir ? "/" : ""}${enc}${m}`);
    }

    const previews = files.filter((f) => f.text && f.text.trim());
    if (previews.length) {
      lines.push("", "── 文本内容预览 ──");
      for (const f of previews.slice(0, 8)) {
        lines.push("", `▸ ${f.path}（${fmtSize(f.size)}）`);
        lines.push(f.text.replace(/\s+$/, "").split("\n").slice(0, 40)
          .map((s) => "    " + s.slice(0, 200)).join("\n"));
      }
    }

    const hits = [];
    for (const f of files) {
      if (!f.text) continue;
      const m = f.text.match(/flag\{[^}]{0,160}\}/gi);
      if (m) for (const h of m) hits.push(`${h}    ← ${f.path}`);
    }
    if (hits.length) lines.push("", "★ 疑似 flag：", ...hits.slice(0, 10).map((h) => "  " + h));

    if ((d.truncated || []).length) {
      lines.push("", `⚠ 以下条目超过回传上限，仅在列表里显示：${d.truncated.slice(0, 6).join("、")}` +
        (d.truncated.length > 6 ? ` 等 ${d.truncated.length} 个` : ""));
    }
    if (d.tail) lines.push("", "7-Zip 输出（尾部）：", d.tail);

    const outFiles = files.map((f) => {
      const base = f.path.split("/").pop() || "file.bin";
      const ext = (base.split(".").pop() || "").toLowerCase();
      return { name: base, mime: MIME_BY_EXT[ext] || "application/octet-stream", bytes: b64Bytes(f.base64) };
    });
    return { text: lines.join("\n"), files: outFiles };
  },
});
