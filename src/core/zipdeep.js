/*
 * zipdeep.js — 深层 ZIP 处理
 *   1) zip-cd-rebuild   中央目录错位重建（local_offset 被污染 / CD 与本地头不一致时）
 *   2) zipcrypto-mask   ZipCrypto 掩码爆破（纯数字 / 字母 / 自定义字符集，支持前后缀）
 *
 * 背景：套娃题常见手法是把内层 zip 的中央目录直接拼进外层，导致外层 4 个条目的
 * local_offset 变成「相对内层」的值。标准解压器按 CD 去找本地头会全部错位，
 * 表现为「压缩包已损坏」。本模块按本地头重扫真实偏移，重建出可解压的 CD。
 */
import {
  bytesStr, hexOf, crc32, CRC_TABLE, inflateRaw, fmtSize, bytePreview, concatBytes,
} from "./util.js";
import { register } from "./registry.js";

/* ================= 本地头扫描 ================= */
const OK_METHODS = new Set([0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 14, 18, 19, 93, 95, 96, 98, 99]);

function scanLocalHeaders(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const out = [];
  const n = bytes.length;
  let i = 0;
  while (i + 30 <= n) {
    const p = bytes.indexOf(0x50, i);
    if (p < 0 || p + 30 > n) break;
    if (!(bytes[p + 1] === 0x4b && bytes[p + 2] === 0x03 && bytes[p + 3] === 0x04)) { i = p + 1; continue; }
    const ver = dv.getUint16(p + 4, true);
    const flags = dv.getUint16(p + 6, true);
    const method = dv.getUint16(p + 8, true);
    const modTime = dv.getUint16(p + 10, true);
    const modDate = dv.getUint16(p + 12, true);
    const crc = dv.getUint32(p + 14, true);
    const compSize = dv.getUint32(p + 18, true);
    const uncompSize = dv.getUint32(p + 22, true);
    const nameLen = dv.getUint16(p + 26, true);
    const extraLen = dv.getUint16(p + 28, true);
    // 严格校验，避免把数据区里偶然出现的 PK\3\4 当成本地头
    const valid = ver <= 63 && method <= 99 && OK_METHODS.has(method) &&
      nameLen > 0 && nameLen < 512 && p + 30 + nameLen + extraLen <= n;
    if (!valid) { i = p + 1; continue; }
    let name = "";
    try { name = bytesStr(bytes.subarray(p + 30, p + 30 + nameLen)); } catch { i = p + 1; continue; }
    // 名字里出现控制字符基本可判定是误命中
    if (/[\x00-\x08\x0e-\x1f]/.test(name)) { i = p + 1; continue; }
    const dataOff = p + 30 + nameLen + extraLen;
    const end = dataOff + compSize;
    if (compSize > 0 && end > n) { i = p + 1; continue; }
    out.push({ off: p, ver, flags, method, modTime, modDate, crc, compSize, uncompSize, name, dataOff, end });
    // 不能按 compSize 跳过：内层 zip 的本地头就藏在 stored 条目的数据区里，
    // 必须全文件扫，才能把嵌套结构一起找出来。
    i = p + 4;
  }
  return out;
}

/** 嵌套判定：本地头的偏移落在某个更外层条目的数据区间内 */
function markNested(heads) {
  const sorted = [...heads].sort((a, b) => a.off - b.off);
  for (let i = 0; i < sorted.length; i++) {
    sorted[i].nested = false;
    for (let j = 0; j < i; j++) {
      const o = sorted[j];
      if (!o.nested && o.compSize > 0 && sorted[i].off >= o.dataOff && sorted[i].off < o.end) {
        sorted[i].nested = true;
        sorted[i].parent = o.name;
        break;
      }
    }
  }
  return sorted;
}

function buildCentralDir(entries, baseOffset = 0) {
  const parts = [];
  let off = baseOffset;
  for (const e of entries) {
    const nameBytes = new TextEncoder().encode(e.name);
    const h = new Uint8Array(46 + nameBytes.length);
    const dv = new DataView(h.buffer);
    dv.setUint32(0, 0x02014b50, true);
    dv.setUint16(4, 20, true);              // version made by
    dv.setUint16(6, Math.min(e.ver || 20, 63), true);
    dv.setUint16(8, e.flags || 0, true);
    dv.setUint16(10, e.method || 0, true);
    dv.setUint16(12, e.modTime || 0, true);
    dv.setUint16(14, e.modDate || 0, true);
    dv.setUint32(16, e.crc >>> 0, true);
    dv.setUint32(20, e.compSize >>> 0, true);
    dv.setUint32(24, e.uncompSize >>> 0, true);
    dv.setUint16(28, nameBytes.length, true);
    dv.setUint16(30, 0, true);              // extra
    dv.setUint16(32, 0, true);              // comment
    dv.setUint16(34, 0, true);              // disk start
    dv.setUint16(36, 0, true);              // internal attr
    dv.setUint32(38, 0, true);              // external attr
    dv.setUint32(42, e.localOff >>> 0, true);
    h.set(nameBytes, 46);
    parts.push(h);
    off += h.length;
  }
  return { bytes: concatBytes(...parts), size: off - baseOffset };
}

function buildEocd(count, cdSize, cdOffset) {
  const h = new Uint8Array(22);
  const dv = new DataView(h.buffer);
  dv.setUint32(0, 0x06054b50, true);
  dv.setUint16(4, 0, true);
  dv.setUint16(6, 0, true);
  dv.setUint16(8, count, true);
  dv.setUint16(10, count, true);
  dv.setUint32(12, cdSize, true);
  dv.setUint32(16, cdOffset, true);
  dv.setUint16(20, 0, true);
  return h;
}

/* ================= 操作 1：CD 错位重建 ================= */
register({
  id: "zip-cd-rebuild",
  cat: "archive",
  name: "ZIP 中央目录错位重建",
  desc: "套娃题专用：外层 CD 的 local_offset 被内层数值污染时，改按本地头重扫真实偏移并重建中央目录，输出能被任何解压器打开的 zip。",
  tags: ["ctf", "hot"],
  kind: "file",
  params: [
    { key: "mode", label: "输出范围", type: "select", default: "top", options: [
      { value: "top", label: "只保留顶层条目（排除嵌在其它条目数据区里的）" },
      { value: "all", label: "全部条目（含嵌套，可能出现重复文件）" },
    ] },
  ],
  runFile: async (bytes, p) => {
    const heads = scanLocalHeaders(bytes);
    if (!heads.length) throw new Error("没扫到任何本地文件头（PK\\x03\\x04），可能不是 ZIP 或被整体加密。");
    const marked = markNested(heads);
    const nested = marked.filter((h) => h.nested);
    const keep = p.mode === "all" ? marked : marked.filter((h) => !h.nested);

    // 重建：数据区原样保留，只重写 CD + EOCD
    const tail = bytes.length;
    const entries = keep.map((h) => ({
      name: h.name, flags: h.flags, method: h.method, modTime: h.modTime, modDate: h.modDate,
      crc: h.crc, compSize: h.compSize, uncompSize: h.uncompSize, localOff: h.off, ver: h.ver,
    }));
    const cd = buildCentralDir(entries, tail);
    const eocd = buildEocd(entries.length, cd.size, tail);
    const fixed = concatBytes(bytes, cd.bytes, eocd);

    const rows = [
      `本地头 ${heads.length} 个，顶层 ${keep.length} 个，嵌套 ${nested.length} 个`,
      "",
      ...keep.map((h) => `✔ @${String(h.off).padStart(9)}  ${h.name}  ${fmtSize(h.compSize)}` +
        (h.flags & 1 ? "  [ZipCrypto 加密]" : "")),
    ];
    if (nested.length) {
      rows.push("", "被判定为嵌套（不写入新 CD）：");
      for (const h of nested) rows.push(`  · @${h.off} ${h.name}   ← 位于「${h.parent}」的数据区内`);
    }
    rows.push("", `已输出 fixed.zip（${fmtSize(fixed.length)}）。用它继续解压 / 爆破即可。`);
    if (nested.length && p.mode === "top") {
      rows.push("提示：嵌套条目说明包里还套了 zip。解出顶层那两个子包后，分别拖回来再做 ZIP 结构分析。");
    }
    return {
      text: rows.join("\n"),
      files: [{ name: "fixed.zip", mime: "application/zip", bytes: fixed }],
    };
  },
});

/* ================= 操作 2：ZipCrypto 掩码爆破 ================= */
const CRC_UPD = (crc, b) => (CRC_TABLE[(crc ^ b) & 0xff] ^ (crc >>> 8)) >>> 0;

function keysOf(pwd) {
  let k0 = 0x12345678, k1 = 0x23456789, k2 = 0x34567890;
  for (let i = 0; i < pwd.length; i++) {
    const c = pwd.charCodeAt(i) & 255;
    k0 = CRC_UPD(k0, c);
    k1 = (Math.imul((k1 + (k0 & 255)) >>> 0, 134775813) + 1) >>> 0;
    k2 = CRC_UPD(k2, (k1 >>> 24) & 255);
  }
  return [k0, k1, k2];
}

function streamByteOf(k2) {
  const t = (k2 | 2) & 0xffff;
  return (Math.imul(t, t ^ 1) >>> 8) & 255;
}

/** 用给定密钥状态解密 data，返回 {out, keys} */
function decryptWith(k0, k1, k2, data) {
  const out = new Uint8Array(data.length);
  let a = k0, b = k1, c = k2;
  for (let i = 0; i < data.length; i++) {
    const p = (data[i] ^ streamByteOf(c)) & 255;
    out[i] = p;
    a = CRC_UPD(a, p);
    b = (Math.imul((b + (a & 255)) >>> 0, 134775813) + 1) >>> 0;
    c = CRC_UPD(c, (b >>> 24) & 255);
  }
  return { out, keys: [a, b, c] };
}

/** 校验 12 字节加密头，同时返回「解完头之后」的密钥状态 */
function headCheck(k0, k1, k2, head12, wantCrc) {
  let a = k0, b = k1, c = k2;
  for (let i = 0; i < 12; i++) {
    const p = (head12[i] ^ streamByteOf(c)) & 255;
    a = CRC_UPD(a, p);
    b = (Math.imul((b + (a & 255)) >>> 0, 134775813) + 1) >>> 0;
    c = CRC_UPD(c, (b >>> 24) & 255);
    if (i === 11) return { match: p === wantCrc, keys: [a, b, c] };
  }
  return { match: false, keys: [a, b, c] };
}

function resolveEntry(zip, wantName) {
  if (wantName) {
    const e = zip.entries.find((x) => x.name === wantName);
    if (!e) throw new Error(`找不到条目「${wantName}」`);
    return e;
  }
  const enc = zip.entries.filter((x) => x.encrypted);
  if (!enc.length) throw new Error("没有加密条目（可能是伪加密，先用「ZIP 伪加密修复」）");
  return enc[0];
}

register({
  id: "zipcrypto-mask",
  cat: "crack",
  name: "ZipCrypto 掩码爆破（数字/字母）",
  desc: "不喂字典也能爆：按字符集 × 位数穷举 ZipCrypto 口令，支持固定前后缀。6 位纯数字约 1 秒跑完，命中即解出文件。",
  tags: ["ctf", "hot"],
  kind: "file",
  params: [
    { key: "charset", label: "字符集", type: "select", default: "digits", options: [
      { value: "digits", label: "纯数字 0-9" },
      { value: "lower", label: "小写字母 a-z" },
      { value: "upper", label: "大写字母 A-Z" },
      { value: "alnum", label: "数字+小写 a-z0-9" },
      { value: "hexlower", label: "十六进制 0-9a-f" },
      { value: "custom", label: "自定义（用下面的输入框）" },
    ] },
    { key: "custom", label: "自定义字符集", type: "text", default: "" },
    { key: "len", label: "位数", type: "number", default: 6 },
    { key: "prefix", label: "固定前缀", type: "text", default: "" },
    { key: "suffix", label: "固定后缀", type: "text", default: "" },
    { key: "entry", label: "目标条目（空=第一个加密条目）", type: "text", default: "" },
    { key: "max", label: "最多尝试", type: "number", default: 3000000 },
  ],
  runFile: async (bytes, p) => {
    const { parseZip } = await import("./archive.js");
    const zip = parseZip(bytes);
    const target = resolveEntry(zip, String(p.entry || "").trim());
    if (!target.encrypted) throw new Error(`条目「${target.name}」没有加密位，不是 ZipCrypto 加密。`);
    if (target.method === 99) throw new Error("这是 AES 加密（method 99），ZipCrypto 爆破无效；请用 zip2john + hashcat -m 13600。");
    if (target.dataOff + 12 > bytes.length) throw new Error("数据偏移越界，先用「ZIP 中央目录错位重建」修一下再爆。");

    const SETS = {
      digits: "0123456789", lower: "abcdefghijklmnopqrstuvwxyz", upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
      alnum: "0123456789abcdefghijklmnopqrstuvwxyz", hexlower: "0123456789abcdef",
    };
    const cs = [...(p.charset === "custom" ? String(p.custom || "") : SETS[p.charset] || SETS.digits)];
    if (!cs.length) throw new Error("字符集为空");
    const len = Math.max(1, Math.min(12, Number(p.len) || 6));
    const prefix = String(p.prefix || "");
    const suffix = String(p.suffix || "");
    const total = Math.pow(cs.length, len);
    const cap = Math.max(1, Number(p.max) || 3000000);
    const limit = Math.min(total, cap);
    if (total > cap) {
      // 不能只爆前 cap 个就算了，得让用户知道范围被截断
    }

    const head12 = bytes.subarray(target.dataOff, target.dataOff + 12);
    // bit3（数据描述符）置位时，加密头最后一字节 = DOS 修改时间高字节；否则 = CRC 最高字节
    const wantCrc = (target.flags & 8) ? ((target.modTime >>> 8) & 255) : ((target.crc >>> 24) & 255);
    const L = cs.length;
    const buf = new Array(len);
    const t0 = performance.now();
    let hit = null;
    let tried = 0;

    for (let v = 0; v < limit; v++) {
      let x = v;
      for (let i = len - 1; i >= 0; i--) { buf[i] = cs[x % L]; x = (x / L) | 0; }
      const pwd = prefix + buf.join("") + suffix;
      tried++;
      const k = keysOf(pwd);
      const chk = headCheck(k[0], k[1], k[2], head12, wantCrc);
      if (!chk.match) continue;
      // 校验字节只是 1/256 的粗筛，完整解一遍确认
      const body = bytes.subarray(target.dataOff + 12, target.dataOff + target.compSize);
      const { out } = decryptWith(chk.keys[0], chk.keys[1], chk.keys[2], body);
      let data = out;
      if (target.method === 8) {
        try { data = await inflateRaw(out); } catch { continue; }
      }
      if (data.length !== target.uncompSize) continue;
      if ((crc32(data) >>> 0) !== (target.crc >>> 0)) continue;
      hit = { pwd, data };
      break;
    }

    const ms = (performance.now() - t0).toFixed(0);
    if (!hit) {
      return {
        text: `尝试 ${tried} 个口令（${ms} ms）未命中。\n\n` +
          `空间: ${cs.length} 个字符 × ${len} 位 = ${total.toLocaleString()} 种${total > cap ? `（本次只跑了前 ${cap.toLocaleString()}，被「最多尝试」截断）` : ""}\n` +
          `建议：\n· 交给「ZIP 加密自动爆破」一条龙（字典 → 6 位 → 4 位 自动选）\n· 确认位数对不对（题目提示「6 位数字」就选纯数字 + 6 位）\n· 加固定前缀/后缀缩小范围\n· 换「ZIP 字典爆破」喂真实字典\n· 密码只写在注释里时，先看「ZIP 结构」页的注释输出`,
      };
    }
    return {
      text: [
        `口令命中：${hit.pwd}（第 ${tried} 个，${ms} ms）`,
        `条目 ${target.name} 解出 ${fmtSize(hit.data.length)}，CRC 校验通过`,
        "",
        bytePreview(hit.data, 3000),
      ].join("\n"),
      files: [{ name: target.name.split("/").pop() || "unzipped.bin", mime: "application/octet-stream", bytes: hit.data }],
    };
  },
});

export { scanLocalHeaders, markNested };
