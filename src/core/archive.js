/*
 * archive.js — 压缩 / 归档：ZIP 结构解析、伪加密检测与修复、条目解压、
 *              ZipCrypto 字典爆破、RAR/7z 识别与口令破解指引。
 */
import {
  strBytes, bytesStr, hexOf, crc32, CRC_TABLE, inflateRaw, fmtSize, concatBytes, printableRatio, bytePreview,
} from "./util.js";
import { register, getOp } from "./registry.js";
import { runOp } from "./run.js";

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
      name, flags, localFlags, method, modTime, modDate, crc, compSize, uncompSize, localOff, dataOff, encHeadLen,
      cdPtr: p,
      date: `${y}-${String(mo).padStart(2, "0")}-${String(d).padStart(2, "0")} ${String(hh).padStart(2, "0")}:${String(mm).padStart(2, "0")}:${String(ss).padStart(2, "0")}`,
      encrypted: !!(flags & 1),
    });
    p += 46 + nameLen + extraLen + cmtLen;
  }
  const estimatedEnd = cdOff + cdSize;
  return { entries, comment, cdOff, cdSize, eocd, trailing: bytes.length - (eocd + 22 + commentLen), estimatedEnd };
}

const METHODS = { 0: "store", 8: "deflate", 9: "deflate64", 12: "bzip2", 14: "lzma", 93: "zstd", 99: "AES" };

/* ---------------- 伪加密判定辅助 ---------------- */

/**
 * 试解一个条目并与中央目录记录的 CRC / 原始大小比对：
 *   skip = 0   正常起点
 *   skip = 12  跳过「假加密头」变体塞在压缩数据前的 12 字节
 * 返回 { ok, why, size }；method 不是 store(0) / deflate(8) 时 why = "unsupported"。
 */
async function verifyPlainEntry(bytes, e, skip = 0) {
  const start = e.dataOff + skip;
  const end = e.dataOff + e.compSize;
  if (!e.dataOff || skip < 0 || start > end || end > bytes.length) return { ok: false, why: "偏移越界" };
  if (e.compSize === 0) {
    return e.uncompSize === 0 && e.crc === 0
      ? { ok: true, size: 0 }
      : { ok: false, why: "空数据但 CRC/大小非 0" };
  }
  const comp = bytes.subarray(start, end);
  let data;
  if (e.method === 0) data = comp;
  else if (e.method === 8) {
    try { data = await inflateRaw(comp); } catch { return { ok: false, why: "inflate 失败" }; }
  } else return { ok: false, why: "unsupported" };
  if (data.length !== e.uncompSize) return { ok: false, why: `解出 ${data.length} B ≠ 记录 ${e.uncompSize} B` };
  if ((crc32(data) >>> 0) !== (e.crc >>> 0)) return { ok: false, why: "CRC 不符" };
  return { ok: true, size: data.length };
}

/**
 * 假加密头变体重建：删除每个头条目数据区最前面的 12 字节，
 * 同时把 CD 的 compSize/localOff、本地头的 compSize/flags、EOCD 的 cdOffset 全部重算。
 * 与删除区间无关的 localOff / cdPtr 也一并平移。
 */
function stripFakeHeads(src, z, heads) {
  // ZIP64 有独立的 EOCD64，偏移结构不同，不做自动重建
  if (z.eocd >= 20) {
    const s = z.eocd - 20;
    if (src[s] === 0x50 && src[s + 1] === 0x4b && src[s + 2] === 0x06 && src[s + 3] === 0x07)
      return { error: "ZIP64 结构暂不支持自动重建，可在「ZIP 条目解压」里直接看明文" };
  }
  const removals = heads.map((e) => ({ start: e.dataOff, len: 12 })).sort((a, b) => a.start - b.start);
  for (let i = 1; i < removals.length; i++) {
    if (removals[i].start < removals[i - 1].start + removals[i - 1].len)
      return { error: "假加密头区间重叠，放弃重建" };
  }
  const shift = (pos) => { let d = 0; for (const r of removals) if (r.start < pos) d += r.len; return pos - d; };
  const parts = [];
  let last = 0;
  for (const r of removals) { parts.push(src.subarray(last, r.start)); last = r.start + r.len; }
  parts.push(src.subarray(last));
  const nb = concatBytes(...parts);
  const ndv = new DataView(nb.buffer, nb.byteOffset, nb.byteLength);
  const headSet = new Set(heads);
  for (const e of z.entries) {
    const cd = shift(e.cdPtr);
    if (cd + 46 > nb.length) return { error: "新的中央目录越界" };
    ndv.setUint32(cd + 42, shift(e.localOff), true);
    if (!headSet.has(e)) continue;
    const newComp = e.compSize - 12;
    ndv.setUint32(cd + 20, newComp, true);
    const cf = ndv.getUint16(cd + 8, true);
    if (cf & 1) ndv.setUint16(cd + 8, cf & ~1, true);
    const lo = shift(e.localOff);
    if (lo + 30 <= nb.length && nb[lo] === 0x50 && nb[lo + 1] === 0x4b && nb[lo + 2] === 0x03 && nb[lo + 3] === 0x04) {
      const lf = ndv.getUint16(lo + 6, true);
      if (lf & 1) ndv.setUint16(lo + 6, lf & ~1, true);
      // bit3（数据描述符）置位时本地头尺寸字段为 0，保持不动
      if (!(lf & 8) && ndv.getUint32(lo + 18, true) === e.compSize) ndv.setUint32(lo + 18, newComp, true);
    }
  }
  const ne = shift(z.eocd);
  if (!(nb[ne] === 0x50 && nb[ne + 1] === 0x4b && nb[ne + 2] === 0x05 && nb[ne + 3] === 0x06))
    return { error: "EOCD 定位失败" };
  ndv.setUint32(ne + 16, shift(z.cdOff), true);
  return { bytes: nb };
}

register({
  id: "zip-structure",
  cat: "archive",
  name: "ZIP 结构 / 伪加密",
  desc: "列出全部条目（方法、标志位、CRC、压缩比、日期），逐条试解（inflate + CRC32）判定「伪加密」（标志位与真实数据不一致）与尾部附加数据。",
  tags: ["hot", "ctf"],
  kind: "file",
  runFile: async (bytes) => {
    const z = parseZip(bytes);
    const states = [];
    let fakeCount = 0, realCount = 0, aesCount = 0, brokenCount = 0;
    for (const e of z.entries) {
      const cdBit = !!(e.flags & 1), localBit = !!(e.localFlags & 1);
      let kind = "plain", note = "";
      if (cdBit || localBit) {
        if (!e.dataOff) {
          kind = "broken"; note = "本地头缺失或 localOff 错位 → 先跑「ZIP 中央目录错位重建」"; brokenCount++;
        } else if (e.method === 99) {
          kind = "aes"; note = "AES 真加密（method 99）"; aesCount++;
        } else {
          const v0 = await verifyPlainEntry(bytes, e, 0);
          if (v0.ok) {
            kind = "fake";
            note = `伪加密（置了加密位，清位后可解，${fmtSize(v0.size)} CRC 校验通过：CD=${cdBit ? 1 : 0} 本地=${localBit ? 1 : 0}）`;
            fakeCount++;
          } else {
            const v12 = await verifyPlainEntry(bytes, e, 12);
            if (v12.ok) {
              kind = "fake-head";
              note = "伪加密·假加密头（压缩数据前多 12 字节，删掉即可解）";
              fakeCount++;
            } else if (e.method === 0 || e.method === 8) {
              kind = "real";
              note = `真加密（ZipCrypto：清位后 ${v0.why}）`;
              realCount++;
            } else if (cdBit !== localBit) {
              kind = "fake";
              note = `伪加密（位模式不一致：CD=${cdBit ? 1 : 0} 本地=${localBit ? 1 : 0}，method ${e.method} 无法本地试解）`;
              fakeCount++;
            } else {
              kind = "unknown";
              note = `method ${e.method} 无法本地试解，两处加密位均为 1 → 按真加密处理`;
              realCount++;
            }
          }
        }
      }
      states.push({ e, kind, note });
    }
    const rows = states.map(({ e, kind, note }) => {
      const tag = kind === "plain" ? "" : kind === "aes" ? "  [AES 加密]" : (e.encrypted ? "  [加密]" : "  [仅本地头加密位]");
      return `${e.name}\n    ${METHODS[e.method] || "method" + e.method}  flags=0x${e.flags.toString(16)}  localFlags=0x${e.localFlags.toString(16)}  crc=${e.crc.toString(16).padStart(8, "0")}  ${fmtSize(e.compSize)} → ${fmtSize(e.uncompSize)}  ${e.date}${tag}${note ? "  ← " + note : ""}`;
    });
    const head = [
      `ZIP：${z.entries.length} 个条目，中央目录 @0x${z.cdOff.toString(16)}，注释 ${z.comment ? JSON.stringify(z.comment) : "无"}`,
      z.trailing > 0 ? `⚠ 文件末尾 EOCD 之后还有 ${z.trailing} 字节附加数据` : "末尾无附加数据",
    ];
    if (fakeCount) head.push(`⚠ 检测到 ${fakeCount} 个伪加密条目（清位 / 删假头即可解） → 用「ZIP 伪加密修复」一键修`);
    else if (!realCount && !aesCount && !brokenCount) head.push("未发现伪加密，也没有加密条目");
    if (realCount) head.push(`真加密条目 ${realCount} 个（ZipCrypto）→ 用「ZIP 加密自动爆破」一条龙跑：字典 → 6 位数字 → 4 位数字`);
    if (brokenCount) head.push(`⚠ 有 ${brokenCount} 个条目本地头错位（无法判断真伪）→ 先跑「ZIP 中央目录错位重建」`);
    if (aesCount) head.push(`AES 条目 ${aesCount} 个 → 用「ZIP 加密自动爆破」（内置 7-Zip 字典 + 0000-9999 掩码）或「压缩包口令爆破（内置 7-Zip）」`);
    return { text: [...head, "", rows.join("\n\n")].join("\n") };
  },
});

register({
  id: "zip-fake-encrypt-fix",
  cat: "archive",
  name: "ZIP 伪加密修复",
  desc: "逐条试解验证的伪加密修复：清中央目录/本地头 bit0 后用 inflate+CRC32 校验；真加密与 AES 自动保留并标出；支持「压缩数据前塞 12 字节假加密头」变体（删头+改尺寸+重算全部偏移）。",
  tags: ["hot", "ctf"],
  kind: "file",
  runFile: async (bytes) => {
    let z;
    try { z = parseZip(bytes); }
    catch (err) { throw new Error(`${err.message}。若是中央目录偏移错位，先跑「ZIP 中央目录错位重建」。`); }
    if (!z.entries.length) throw new Error("中央目录里没有解析出条目（EOCD 计数为 0 或 CD 损坏）");

    const out = new Uint8Array(bytes);
    const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    const rows = [];
    const heads = [];
    let fixed = 0, real = 0, aes = 0, plainEntries = 0;

    for (const e of z.entries) {
      const cdBit = !!(e.flags & 1), localBit = !!(e.localFlags & 1);
      if (!cdBit && !localBit) { plainEntries++; continue; }
      if (e.method === 99) {
        aes++;
        rows.push(`✘ ${e.name}  AES 真加密（method 99）→ 保留原样，需口令（内置 7-Zip 爆破）`);
        continue;
      }
      if (!e.dataOff || e.dataOff + e.compSize > out.length) {
        real++;
        rows.push(`✘ ${e.name}  本地头定位失败（localOff=0x${e.localOff.toString(16)}）→ 保留原样，先跑「中央目录错位重建」`);
        continue;
      }

      // 1) 清位后直接能解 → 标准伪加密
      const v0 = await verifyPlainEntry(bytes, e, 0);
      if (v0.ok) {
        const cdFlags = dv.getUint16(e.cdPtr + 8, true);
        const lf = dv.getUint16(e.localOff + 6, true);
        if (cdFlags & 1) dv.setUint16(e.cdPtr + 8, cdFlags & ~1, true);
        if (lf & 1) dv.setUint16(e.localOff + 6, lf & ~1, true);
        fixed++;
        rows.push(`✔ ${e.name}  伪加密 → 已清加密位（CD=${cdBit ? 1 : 0}，本地=${localBit ? 1 : 0}），清位后解出 ${fmtSize(v0.size)}，CRC 校验通过`);
        continue;
      }

      // 2) 跳过 12 字节假加密头后能解 → 假头变体
      const v12 = await verifyPlainEntry(bytes, e, 12);
      if (v12.ok) {
        heads.push(e);
        rows.push(`✔ ${e.name}  伪加密·假加密头 → 清标志位并删除数据前 12 字节假头（跳过假头后 ${fmtSize(v12.size)}，CRC 校验通过）`);
        continue;
      }

      // 3) 解不出：method 不支持本地试解时退回位模式判断，否则判定真加密（保留，不破坏）
      if (e.method !== 0 && e.method !== 8) {
        if (cdBit !== localBit) {
          const cdFlags = dv.getUint16(e.cdPtr + 8, true);
          const lf = dv.getUint16(e.localOff + 6, true);
          if (cdFlags & 1) dv.setUint16(e.cdPtr + 8, cdFlags & ~1, true);
          if (lf & 1) dv.setUint16(e.localOff + 6, lf & ~1, true);
          fixed++;
          rows.push(`✔ ${e.name}  伪加密（method ${e.method} 无法本地试解，按位模式：CD=${cdBit ? 1 : 0} / 本地=${localBit ? 1 : 0} 不一致）→ 已清位，请用 7-Zip 复核`);
        } else {
          real++;
          rows.push(`✘ ${e.name}  method ${e.method} 无法本地试解，两处加密位均为 1 → 按真加密保留`);
        }
        continue;
      }
      real++;
      rows.push(`✘ ${e.name}  真加密（ZipCrypto：清位后 ${v0.why}）→ 保留原样，请用「ZipCrypto 掩码 / ZIP 字典爆破」`);
    }

    // 应用修改：假头变体需要重建文件，普通伪加密只需原位移改
    let finalBytes = null;
    if (heads.length) {
      const r = stripFakeHeads(out, z, heads);
      if (r.error) {
        rows.push(`⚠ 假加密头重建失败：${r.error}（标志位已清，但数据前的 12 字节还在，仍无法直接解压）`);
        finalBytes = fixed > 0 ? out : null;
      } else {
        finalBytes = r.bytes;
        fixed += heads.length;
      }
    } else if (fixed > 0) {
      finalBytes = out;
    }

    const head = [`处理 ${z.entries.length} 个条目：伪加密修复 ${fixed} 个，真加密保留 ${real} 个，AES 保留 ${aes} 个，正常未置位 ${plainEntries} 个`];
    if (!fixed) head.push("没有可修的伪加密条目。");
    else head.push(`已输出 fixed.zip（${fmtSize(finalBytes.length)}），解压即可。`);
    if (real) head.push("真加密条目未被破坏：用「ZIP 字典爆破 / ZipCrypto 掩码爆破」跑口令。");
    if (aes) head.push("AES 条目（method 99）是真加密：用内置 7-Zip 口令爆破，或 zip2john + hashcat -m 13600。");
    return {
      text: [...head, "", ...rows].join("\n"),
      files: finalBytes ? [{ name: "fixed.zip", mime: "application/zip", bytes: finalBytes }] : [],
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
  // APPNOTE：bit3（数据描述符）置位时，12 字节头最后一字节是 DOS 修改时间的高字节；
  // 未置位时才是 CRC 的最高字节。旧实现写成 dec[11] === dec[11]，会对任意口令恒通过。
  const expect = (e.flags & 8) ? ((e.modTime >>> 8) & 0xff) : ((e.crc >>> 24) & 0xff);
  if (dec[11] === expect) return { ok: true, entry: e, password: pw };
  return { ok: false };
}

/** 用口令完整解开一个 ZipCrypto 条目（12 字节头 + 数据流 + inflate + CRC 验证），失败返回 null */
async function decryptEntry(zipBytes, e, pw) {
  if (!e || e.dataOff + 12 > zipBytes.length) return null;
  const zc = new ZipCrypto(pw);
  zc.decrypt(zipBytes.subarray(e.dataOff, e.dataOff + 12));
  const comp = zipBytes.subarray(e.dataOff + 12, e.dataOff + e.compSize);
  const plain = zc.decrypt(comp);
  let data = plain;
  if (e.method === 8) {
    try { data = await inflateRaw(plain); } catch { return null; }
  } else if (e.method !== 0) return null;
  if (data.length !== e.uncompSize) return null;
  if ((crc32(data) >>> 0) !== (e.crc >>> 0)) return null;
  return data;
}

/** 用口令读出一个 ZIP 条目（明文条目 pw 忽略；ZipCrypto 条目走解密；AES 条目返回 null） */
export async function zipEntryData(zipBytes, e, pw = "") {
  if (!e) return null;
  if (e.encrypted) return decryptEntry(zipBytes, e, pw || "");
  if (!e.dataOff || e.dataOff + e.compSize > zipBytes.length) return null;
  const comp = zipBytes.subarray(e.dataOff, e.dataOff + e.compSize);
  let data = comp;
  if (e.method === 8) {
    try { data = await inflateRaw(comp); } catch { return null; }
  } else if (e.method !== 0) return null;
  if (data.length !== e.uncompSize) return null;
  if ((crc32(data) >>> 0) !== (e.crc >>> 0)) return null;
  return data;
}

/* 内置常用口令字典（ZIP 字典爆破与自动爆破共用） */
const ZIP_BUILTIN_DICT = [
  "123456", "password", "12345678", "admin", "flag", "ctf", "1234", "000000", "111111", "123123",
  "qwerty", "abc123", "1qaz2wsx", "root", "test", "zip", "letmein", "iloveyou", "666666", "888888",
  "12345", "1234567", "123456789", "1234567890", "123123123", "11111111", "0000", "00000",
  "123", "321", "520", "5201314", "112233", "121212", "654321", "987654321", "147258369",
  "password1", "passw0rd", "P@ssw0rd", "P@ssword", "qwerty123", "qwertyuiop", "1q2w3e4r", "1q2w3e",
  "asd123", "zxcvbnm", "admin123", "root123", "test123", "guest", "welcome", "changeme", "secret",
  "woaini", "7758521", "a123456", "aa123456", "123qwe", "qwe123", "123abc", "1qaz2wsx3edc",
];

/* 内置 7-Zip 自动爆破用的 34 条常用口令（与一键链保持一致） */
const A7Z_BUILTIN_DICT = "0\n1\n123\n1234\n12345\n123456\n1234567\n12345678\n123456789\n1234567890\npassword\npasswd\nadmin\nroot\ntoor\nflag\nctf\nqwerty\n111111\n000000\n666666\n888888\nabc123\n1qaz2wsx\nP@ssw0rd\npassword123\nguest\ntest\ntest123\n2023\n2024\n2025\n2026\nflag{123456}\n";

register({
  id: "zip-crack",
  cat: "crack",
  name: "ZIP 字典爆破（ZipCrypto）",
  desc: "传统 ZipCrypto 加密 ZIP 的口令字典爆破：12 字节头粗筛 + 完整解压 CRC 复核，命中即解出条目；AES（method 99）会提示改用内置 7-Zip 爆破。",
  tags: ["ctf", "hot"],
  kind: "file",
  params: [
    { key: "dict", label: "字典（每行一个，可留空用内置常见口令）", type: "textarea", default: "" },
    { key: "entry", label: "目标条目名（空=第一个 ZipCrypto 条目）", type: "text", default: "" },
    { key: "max", label: "最多尝试", type: "number", default: 200000 },
  ],
  runFile: async (bytes, p) => {
    const z = parseZip(bytes);
    const encs = z.entries.filter((e) => e.encrypted);
    if (!encs.length) throw new Error("没有加密条目（可能是伪加密，先用「ZIP 伪加密修复」）");
    const zcEnc = encs.filter((e) => e.method !== 99);
    if (!zcEnc.length) throw new Error("这是 AES 加密（method 99），ZipCrypto 字典爆破无效；请用「压缩包口令爆破（内置 7-Zip）」或 zip2john + hashcat -m 13600。");
    const target = p.entry ? z.entries.find((e) => e.name === p.entry) : zcEnc[0];
    if (!target) throw new Error(`找不到条目「${p.entry}」`);
    if (target.method === 99) throw new Error(`条目「${target.name}」是 AES 加密（method 99），ZipCrypto 爆破无效。`);
    let words = p.dict ? p.dict.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) : ZIP_BUILTIN_DICT;
    const max = Number(p.max) || 200000;
    if (words.length > max) words = words.slice(0, max);
    const t0 = performance.now();
    let hit = null, data = null;
    for (const w of words) {
      const r = tryPassword(bytes, target, w);
      if (!r.ok) continue;
      // 头部 1 字节只是 1/256 的粗筛：必须解压 + CRC 都过才算命中
      const d = await decryptEntry(bytes, target, w);
      if (d) { hit = w; data = d; break; }
    }
    const ms = (performance.now() - t0).toFixed(0);
    if (!hit) {
      return { text: `尝试 ${words.length} 个口令（${ms} ms）未命中。\n\n建议：\n· 换更大字典（rockyou.txt 前 10 万条先试）\n· 纯数字口令交给「ZIP 加密自动爆破」：自动按 自定义字典 → 内置 62 条 → 6 位 → 4 位 依次跑\n· 若知道明文片段，可试「已知明文攻击（bkcrack）」` };
    }
    const preview = bytePreview(data, 4000);
    return {
      text: `口令命中：${hit}（第 ${words.indexOf(hit) + 1}/${words.length} 个，${ms} ms）\n条目 ${target.name} 解出 ${fmtSize(data.length)}（CRC 校验通过）\n\n${preview}`,
      files: [{ name: target.name.split("/").pop() || "unzipped.bin", mime: "application/octet-stream", bytes: data }],
    };
  },
});

/* ---------------- ZIP 加密自动爆破（工作台一条龙入口） ---------------- */

/** 与 zip-structure 同一套逐条判定，只返回计数 */
async function classifyZipEntries(bytes) {
  const z = parseZip(bytes);
  const c = { plain: 0, fake: 0, real: 0, aes: 0, broken: 0 };
  for (const e of z.entries) {
    const cdBit = !!(e.flags & 1), localBit = !!(e.localFlags & 1);
    if (!cdBit && !localBit) { c.plain++; continue; }
    if (!e.dataOff || e.dataOff > bytes.length) { c.broken++; continue; }
    if (e.method === 99) { c.aes++; continue; }
    const v0 = await verifyPlainEntry(bytes, e, 0);
    if (v0.ok) { c.fake++; continue; }
    const v12 = await verifyPlainEntry(bytes, e, 12);
    if (v12.ok) { c.fake++; continue; }
    if (e.method === 0 || e.method === 8) { c.real++; continue; }
    if (cdBit !== localBit) c.fake++; else c.real++;
  }
  return c;
}

const FLAG_PAT = /(?:[A-Za-z0-9_]*ctf[A-Za-z0-9_]*|[A-Za-z0-9_]*flag[A-Za-z0-9_]*)\s*\{[^}\r\n]{1,160}\}/gi;

function flagsInBytes(bytes) {
  const out = [];
  if (!bytes || !bytes.length) return out;
  const s = bytesStr(bytes.subarray(0, Math.min(bytes.length, 4 * 1024 * 1024)));
  for (const m of s.matchAll(FLAG_PAT)) if (!out.includes(m[0])) out.push(m[0]);
  return out;
}

register({
  id: "zip-auto-crack",
  cat: "crack",
  name: "ZIP 加密自动爆破",
  desc: "拖入 ZIP 一条龙：先判伪加密 / ZipCrypto / AES —— 伪加密自动带校验修复并解压；ZipCrypto 自动依次跑 字典 → 6 位数字 → 4 位数字；AES 走内置 7-Zip 字典 → 0000-9999 掩码。命中口令直接解出文件并标出 flag。",
  tags: ["hot", "ctf", "zip", "口令"],
  kind: "file",
  autoRun: true,
  params: [
    { key: "dict", label: "自定义字典（每行一个，留空用内置 62 条）", type: "textarea", default: "" },
  ],
  runFile: async (bytes, p, ctx) => {
    const name = (ctx && ctx.name) || "input.zip";
    const t0 = performance.now();
    const steps = [];   // { label, ok, hit, ms, note, fullText }
    const files = [];
    let cur = bytes;
    let z;
    try { z = parseZip(cur); }
    catch (e) { return { text: `解析 ZIP 失败：${e.message}\n若是中央目录偏移错位，先跑「ZIP 中央目录错位重建」再试。` }; }
    if (!z.entries.length) {
      return { text: `ZIP 里没有条目（中央目录计数为 0）：${name}（${fmtSize(bytes.length)}）。\n可能为空包或 EOCD 被改，先跑「ZIP 结构 / 伪加密」核对。` };
    }
    const clsLine = (c) =>
      `正常 ${c.plain} · 伪加密 ${c.fake} · ZipCrypto 真加密 ${c.real} · AES ${c.aes}` +
      (c.broken ? ` · 本地头错位 ${c.broken}` : "");
    let cls = await classifyZipEntries(cur);
    const head = [`ZIP：${name}（${fmtSize(bytes.length)}），${z.entries.length} 个条目 —— ${clsLine(cls)}`];

    const pushFiles = (arr) => {
      for (const f of arr || []) {
        if (files.length >= 40) break;
        if (f && f.bytes && f.bytes.length) files.push(f);
      }
    };
    const brief = (t) => {
      const ls = String(t || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      const m = ls.find((s) => /未命中|命中口令|口令命中/.test(s));
      return (m || ls[0] || "（无输出）").slice(0, 120);
    };
    const record = (label, ok, hit, ms, note, fullText = "") => {
      steps.push({ label, ok, hit, ms, note, fullText });
    };

    // 1) 伪加密（含假加密头）：先带校验修复，修好的包接续后续步骤
    const wasFake = cls.fake > 0;
    if (wasFake) {
      const fixOp = getOp("zip-fake-encrypt-fix");
      if (fixOp) {
        const t = performance.now();
        try {
          const r = await runOp(fixOp, "file", cur, {}, ctx);
          const fixed = (r.files || [])[0];
          if (fixed?.bytes?.length) {
            cur = fixed.bytes;
            z = parseZip(cur);
            cls = await classifyZipEntries(cur);
            pushFiles([fixed]);
            record("伪加密修复（带 CRC 校验，修好的包接续）", true, true, r.ms || performance.now() - t,
              `产出 fixed.zip（${fmtSize(cur.length)}）→ 复检：${clsLine(cls)}`, r.text);
          } else {
            record("伪加密修复（带 CRC 校验）", true, false, r.ms || performance.now() - t, brief(r.text), r.text);
          }
        } catch (e) {
          record("伪加密修复（带 CRC 校验）", false, false, performance.now() - t, `失败：${e.message}`);
        }
      }
    }

    // 统一的爆破尝试：命中就收文件与口令
    const attempt = async (label, opId, params, hitRe, pwdRe) => {
      const op = getOp(opId);
      if (!op) { record(label, false, false, 0, `（操作 ${opId} 未注册）`); return { hit: false }; }
      const t = performance.now();
      try {
        const r = await runOp(op, "file", cur, params, ctx);
        const text = r.text || "";
        const hit = hitRe.test(text);
        const pm = text.match(pwdRe);
        record(label, true, hit, r.ms || performance.now() - t,
          hit ? `口令 ${pm ? pm[1] : "?"} · 解出 ${(r.files || []).length} 个文件` : brief(text), text);
        if (hit) { pushFiles(r.files); return { hit: true, pwd: pm ? pm[1] : "", text, files: r.files || [] }; }
        return { hit: false, text };
      } catch (e) {
        record(label, false, false, performance.now() - t, `失败：${e.message}`);
        return { hit: false };
      }
    };

    let solved = null;
    let extractInfo = null;

    if (cls.real === 0 && cls.aes === 0) {
      // 2) 未加密（含刚修完的伪加密）：直接解压展示
      const extOp = getOp("zip-extract");
      if (extOp) {
        const t = performance.now();
        try {
          const r = await runOp(extOp, "file", cur, { preview: 3000 }, ctx);
          pushFiles(r.files);
          record(wasFake ? "解压修复后的包" : "直接解压（未加密）", true, true, r.ms || performance.now() - t,
            `${(r.files || []).length} 个条目`, r.text);
          extractInfo = r;
        } catch (e) {
          record("条目解压", false, false, performance.now() - t, `失败：${e.message}`);
        }
      }
    } else {
      // 3) ZipCrypto：字典 → 6 位数字 → 4 位数字
      const PWD_ZC = /口令命中：([^\s（(]+)/;
      if (cls.real > 0) {
        const dictParams = String(p.dict || "").trim() ? { dict: p.dict, max: 200000 } : { max: 800 };
        let r = await attempt("ZipCrypto 字典爆破（内置 62 条）", "zip-crack", dictParams, /口令命中：/, PWD_ZC);
        if (r.hit) solved = { how: "ZipCrypto 字典", pwd: r.pwd, text: r.text, files: r.files };
        if (!solved) {
          r = await attempt("ZipCrypto 6 位数字爆破（000000-999999）", "zipcrypto-mask", { charset: "digits", len: 6, max: 1000000 }, /口令命中：/, PWD_ZC);
          if (r.hit) solved = { how: "ZipCrypto 6 位数字", pwd: r.pwd, text: r.text, files: r.files };
        }
        if (!solved) {
          r = await attempt("ZipCrypto 4 位数字爆破（0000-9999）", "zipcrypto-mask", { charset: "digits", len: 4, max: 20000 }, /口令命中：/, PWD_ZC);
          if (r.hit) solved = { how: "ZipCrypto 4 位数字", pwd: r.pwd, text: r.text, files: r.files };
        }
      }
      // 多条目包：命中的口令交给内置 7-Zip 把其余条目也解出来（zip-crack / 掩码只导出目标条目）
      if (solved && solved.pwd && z.entries.length > 1) {
        const exOp = getOp("a7z-extract");
        if (exOp) {
          const t = performance.now();
          try {
            const r = await runOp(exOp, "file", cur, { pwd: solved.pwd, preview: 1200 }, ctx);
            const got = (r.files || []).filter((f) => f.bytes && f.bytes.length);
            const extra = got.filter((g) => !files.some((f) => f.name === g.name && f.bytes.length === g.bytes.length));
            pushFiles(extra);
            record("多条目解包（用命中口令导出全部条目）", true, got.length > 0, r.ms || performance.now() - t,
              `${got.length} 个文件${extra.length ? `（新增 ${extra.length}）` : ""}`, r.text);
          } catch (e) {
            record("多条目解包（用命中口令导出全部条目）", false, false, performance.now() - t, `失败：${e.message}`);
          }
        }
      }
      // 4) AES（method 99）：内置 7-Zip 字典 → 0000-9999 掩码
      const PWD_A7Z = /命中口令：([^\s，,）)]+)/;
      if (!solved && cls.aes > 0) {
        let r = await attempt("内置 7-Zip 字典爆破（34 条常用口令）", "a7z-brute", { dict: A7Z_BUILTIN_DICT, max: 240 }, /命中口令：/, PWD_A7Z);
        if (r.hit) solved = { how: "内置 7-Zip 字典", pwd: r.pwd, text: r.text, files: r.files };
        if (!solved) {
          r = await attempt("内置 7-Zip 数字掩码爆破（0000-9999）", "a7z-brute", { mask: "?d?d?d?d", max: 10000 }, /命中口令：/, PWD_A7Z);
          if (r.hit) solved = { how: "内置 7-Zip 4 位数字掩码", pwd: r.pwd, text: r.text, files: r.files };
        }
      }
    }

    // 5) 汇总报告
    const out = [];
    out.push(`ZIP 加密自动爆破 · ${name}（${fmtSize(bytes.length)}），用时 ${Math.round(performance.now() - t0)} ms`);
    out.push(...head);
    if (steps.length) {
      out.push("");
      out.push("执行记录：");
      steps.forEach((s, i) => {
        const mark = s.hit ? "✔" : s.ok ? "·" : "✘";
        out.push(`  ${i + 1}. ${mark} ${s.label}  ${Math.round(s.ms)} ms  ${s.note || ""}`);
      });
    }
    out.push("");
    if (solved) {
      out.push(`★ 命中口令：${solved.pwd || "（见详情）"}（方式：${solved.how}）`);
      out.push(`✔ 已解出 ${files.length} 个文件，可在下方直接下载。`);
    } else if (cls.real > 0 || cls.aes > 0) {
      out.push("✘ 自动爆破未命中。下一步：");
      out.push("  · 自定义字典：在上方参数填 rockyou 前 10 万条再跑，或去「压缩包口令爆破（内置 7-Zip）」");
      if (cls.aes) out.push("  · AES 6 位数字不在自动范围（约 18 分钟）：去「压缩包口令爆破（内置 7-Zip）」填掩码 ?d?d?d?d?d?d");
      out.push("  · 已知明文片段时 bkcrack 比爆破快几个数量级（本机命令行）");
    } else if (wasFake) {
      out.push("✔ 伪加密已修复并解出内容（无需口令）。");
    }

    const flags = [];
    const addFlags = (t) => { for (const m of String(t || "").matchAll(FLAG_PAT)) if (!flags.includes(m[0])) flags.push(m[0]); };
    for (const s of steps) addFlags(s.fullText);
    for (const f of files) for (const fl of flagsInBytes(f.bytes)) if (!flags.includes(fl)) flags.push(fl);
    if (flags.length) {
      out.push("");
      out.push("★ flag：");
      for (const f of flags.slice(0, 8)) out.push("  " + f);
    }

    const detail = solved?.text || extractInfo?.text || "";
    if (detail) out.push("", "── 解出内容预览 ──", detail.length > 3000 ? detail.slice(0, 3000) + "\n…" : detail);

    return { text: out.join("\n"), files };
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
    let encSkipped = 0;
    let re = null;
    if (p.only) { try { re = new RegExp(p.only, "i"); } catch { re = null; } }
    for (const e of z.entries) {
      if (e.encrypted) { encSkipped++; rows.push(`⛔ ${e.name}（加密，跳过）`); continue; }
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
    const tail = encSkipped
      ? `\n\n提示：有 ${encSkipped} 个加密条目被跳过 → 真加密用「ZIP 加密自动爆破」自动跑字典 + 数字掩码；伪加密用「ZIP 伪加密修复」。`
      : "";
    return { text: (rows.join("\n\n") || "无匹配条目") + tail, files };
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
      lines.push("", "ZIP 破解：", "  本工具「ZIP 加密自动爆破」一条龙：伪加密自动修；ZipCrypto 字典 → 6 位数字 → 4 位数字；AES 走内置 7-Zip 字典 + 0000-9999 掩码",
        "  也可以手动跑「ZIP 字典爆破 / ZipCrypto 掩码爆破」；AES 6 位以上用 zip2john + hashcat -m 13600",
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
