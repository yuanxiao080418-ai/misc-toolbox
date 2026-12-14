/*
 * imagefmt.js — 图像结构 / 隐写：PNG 块、CRC、IHDR 宽高、APNG 帧、GIF 帧、
 *               JPEG EXIF、LSB 提取、位平面、色道运算、双图像素差。
 * 纯字节解析部分不依赖 DOM；涉及像素的操作使用 canvas（浏览器）。
 */
import {
  strBytes, bytesStr, hexOf, crc32, crc32Hex, concatBytes, inflateZlib, fmtSize, looksLikeText, bytePreview, esc,
} from "./util.js";
import { register } from "./registry.js";

/* ================= 通用：字节 → 图像 ================= */
async function blobImage(bytes, mime = "image/png") {
  const blob = new Blob([bytes], { type: mime });
  const url = URL.createObjectURL(blob);
  const img = new Image();
  img.src = url;
  await img.decode().catch(() => new Promise((res, rej) => { img.onload = res; img.onerror = rej; }));
  return { img, url };
}

function imageDataOf(img) {
  const cv = document.createElement("canvas");
  cv.width = img.naturalWidth || img.width;
  cv.height = img.naturalHeight || img.height;
  const ctx = cv.getContext("2d", { willReadFrequently: true });
  ctx.drawImage(img, 0, 0);
  return { cv, ctx, data: ctx.getImageData(0, 0, cv.width, cv.height), w: cv.width, h: cv.height };
}

async function pngBytesFromImageData(data, w, h) {
  const cv = document.createElement("canvas");
  cv.width = w; cv.height = h;
  cv.getContext("2d").putImageData(data, 0, 0);
  const blob = await new Promise((r) => cv.toBlob(r, "image/png"));
  return new Uint8Array(await blob.arrayBuffer());
}

/* ================= PNG 块解析 ================= */
const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

export function parsePng(bytes) {
  for (let i = 0; i < 8; i++) if (bytes[i] !== PNG_SIG[i]) throw new Error("不是 PNG（签名不匹配）");
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let off = 8;
  const chunks = [];
  while (off + 12 <= bytes.length) {
    const len = dv.getUint32(off);
    const type = bytesStr(bytes.subarray(off + 4, off + 8));
    if (!/^[A-Za-z]{4}$/.test(type)) { chunks.push({ type: "!!" + type, len: -1, off, bad: true }); break; }
    const dataStart = off + 8;
    const data = bytes.subarray(dataStart, dataStart + len);
    const crcStored = dv.getUint32(dataStart + len);
    const crcCalc = crc32(bytes.subarray(off + 4, dataStart + len));
    chunks.push({ type, len, off, data, crcStored, crcCalc, crcOk: crcStored === crcCalc });
    off = dataStart + len + 4;
    if (type === "IEND") break;
  }
  return { chunks, endOffset: off, trailing: bytes.length - off };
}

function ihdrInfo(data) {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  return {
    w: dv.getUint32(0), h: dv.getUint32(4), bitDepth: data[8], colorType: data[9],
    compression: data[10], filter: data[11], interlace: data[12],
  };
}

const COLOR_TYPES = { 0: "灰度", 2: "真彩 RGB", 3: "调色板", 4: "灰度+Alpha", 6: "真彩 RGBA" };

register({
  id: "png-chunks",
  cat: "imgforensic",
  name: "PNG 块解析",
  desc: "逐块列出 IHDR/PLTE/tEXt/zTXt/iTXt/IDAT/IEND，校验 CRC、解压文本块、定位 IEND 后附加数据。",
  tags: ["stego", "hot"],
  kind: "file",
  runFile: async (bytes, p, ctx) => {
    const { chunks, endOffset, trailing } = parsePng(bytes);
    const rows = [];
    let ihdr = null, palette = null;
    const texts = [];
    for (const c of chunks) {
      const mark = c.crcOk ? "✔" : "✘";
      rows.push(`${c.type}  len=${String(c.len).padStart(6)}  crc=${c.crcOk ? "OK" : "BAD(" + (c.crcCalc >>> 0).toString(16) + "≠" + (c.crcStored >>> 0).toString(16) + ")"}  @0x${c.off.toString(16)}`);
      if (c.type === "IHDR") ihdr = ihdrInfo(c.data);
      if (c.type === "PLTE") palette = c.data;
      if (c.type === "tEXt") {
        const s = bytesStr(c.data);
        const i = s.indexOf("\0");
        texts.push(`[tEXt] ${s.slice(0, i)}: ${s.slice(i + 1)}`);
      }
      if (c.type === "zTXt") {
        const s = bytesStr(c.data.subarray(0, c.data.indexOf(0)));
        try { texts.push(`[zTXt] ${s}: ${bytesStr(await inflateZlib(c.data.subarray(c.data.indexOf(0) + 2)))}`); }
        catch { texts.push(`[zTXt] ${s}: (解压失败)`); }
      }
      if (c.type === "iTXt") {
        const i = c.data.indexOf(0);
        const key = bytesStr(c.data.subarray(0, i));
        const compFlag = c.data[i + 1];
        let j = i + 3;
        const langEnd = c.data.indexOf(0, j); j = langEnd + 1;
        const transEnd = c.data.indexOf(0, j);
        const raw = c.data.subarray(transEnd + 1);
        try { texts.push(`[iTXt] ${key}: ${compFlag ? bytesStr(await inflateZlib(raw)) : bytesStr(raw)}`); }
        catch { texts.push(`[iTXt] ${key}: (解压失败)`); }
      }
    }
    const head = ihdr ? `尺寸 ${ihdr.w}×${ihdr.h}  位深 ${ihdr.bitDepth}  颜色类型 ${ihdr.colorType}（${COLOR_TYPES[ihdr.colorType] || "?"}）  隔行 ${ihdr.interlace}` : "";
    const tailParts = [];
    if (trailing > 0) {
      const tail = bytes.subarray(endOffset, Math.min(endOffset + 512, bytes.length));
      tailParts.push(`⚠ IEND 之后还有 ${trailing} 字节附加数据：\n${hexOf(tail)}`);
      tailParts.push(`可打印：${bytesStr(tail).replace(/[^\x20-\x7e]/g, "·")}`);
    }
    if (palette) tailParts.push(`PLTE 调色板 ${palette.length / 3} 色，前 8 色：${[...Array(Math.min(8, palette.length / 3))].map((_, i) => hexOf(palette.subarray(i * 3, i * 3 + 3))).join(" ")}`);
    return {
      text: [head, "", rows.join("\n"), "", texts.length ? "文本块：\n" + texts.join("\n") : "无文本块", "", tailParts.join("\n")].join("\n"),
    };
  },
});

register({
  id: "png-ihdr-fix",
  cat: "imgforensic",
  name: "PNG 宽高修复 / 爆破",
  desc: "IHDR 宽高被改导致打不开时，直接改回指定宽高并重算 CRC，输出可下载的修复图。",
  tags: ["ctf", "hot"],
  kind: "file",
  params: [
    { key: "w", label: "宽（0=保持）", type: "number", default: 0 },
    { key: "h", label: "高（0=保持）", type: "number", default: 0 },
  ],
  runFile: async (bytes, p) => {
    const out = new Uint8Array(bytes);
    const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    const { chunks } = parsePng(out);
    const ihdr = chunks.find((c) => c.type === "IHDR");
    if (!ihdr) throw new Error("找不到 IHDR");
    const info = ihdrInfo(ihdr.data);
    const w = Number(p.w) || info.w, h = Number(p.h) || info.h;
    dv.setUint32(ihdr.off + 8, w);
    dv.setUint32(ihdr.off + 12, h);
    const crcStart = ihdr.off + 4, crcEnd = ihdr.off + 8 + 13;
    dv.setUint32(crcEnd, crc32(out.subarray(crcStart, crcEnd)));
    // IDAT 长度校验：给出提示（真实字节数 = h * 行字节）
    const idatLen = chunks.filter((c) => c.type === "IDAT").reduce((n, c) => n + c.len, 0);
    const bpp = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[info.colorType] || 1;
    const rowBytes = Math.ceil(w * bpp * info.bitDepth / 8) + 1;
    const expect = rowBytes * h;
    const note = Math.abs(expect - idatLen) <= 4 ? "✓ IDAT 长度与设定尺寸吻合" : `⚠ IDAT 解压后应约 ${expect} 字节，实际压缩后 ${idatLen}，尺寸可能仍不对`;
    return {
      text: `原尺寸 ${info.w}×${info.h} → 新尺寸 ${w}×${h}\n${note}\n\n已重算 IHDR CRC 并输出修复文件。`,
      files: [{ name: "fixed.png", mime: "image/png", bytes: out }],
    };
  },
});

register({
  id: "apng-frames",
  cat: "video",
  name: "APNG 帧提取",
  desc: "解析 acTL/fcTL/fdAT，导出每一帧为独立 PNG（APNG 眼皮文字、逐帧隐写必备）。",
  tags: ["stego", "hot"],
  kind: "file",
  params: [{ key: "max", label: "最多导出帧数", type: "number", default: 40 }],
  runFile: async (bytes, p) => {
    const { chunks } = parsePng(bytes);
    const ihdrC = chunks.find((c) => c.type === "IHDR");
    if (!ihdrC) throw new Error("缺少 IHDR");
    const actl = chunks.find((c) => c.type === "acTL");
    if (!actl) throw new Error("这不是 APNG（缺少 acTL）；若是静态 PNG，请用「PNG 块解析」。");
    const dv = new DataView(actl.data.buffer, actl.data.byteOffset, actl.data.byteLength);
    const numFrames = dv.getUint32(0);
    const plte = chunks.filter((c) => c.type === "PLTE" || c.type === "tRNS");
    const ihdrRaw = ihdrC.data;
    const frames = [];
    let cur = null;
    const idat = [];
    for (const c of chunks) {
      if (c.type === "fcTL") {
        const d = new DataView(c.data.buffer, c.data.byteOffset, c.data.byteLength);
        cur = { w: d.getUint32(4), h: d.getUint32(8), x: d.getUint32(12), y: d.getUint32(16), delayNum: d.getUint16(20), delayDen: d.getUint16(22), dispose: c.data[24], blend: c.data[25], data: [] };
        frames.push(cur);
      } else if (c.type === "fdAT" && cur) {
        cur.data.push(c.data.subarray(4));
      } else if (c.type === "IDAT" && frames.length === 0) {
        idat.push(c.data);
      }
    }
    if (frames.length && frames[0].data.length === 0 && idat.length) frames[0].data = idat;
    const files = [];
    const rows = [`APNG：${numFrames} 帧，循环 ${dv.getUint32(4) === 0 ? "无限" : dv.getUint32(4) + " 次"}，画布 ${ihdrInfo(ihdrRaw).w}×${ihdrInfo(ihdrRaw).h}`];
    const max = Math.min(Number(p.max) || 40, frames.length);
    for (let i = 0; i < max; i++) {
      const f = frames[i];
      if (!f.data.length) { rows.push(`帧 ${i}: 无数据`); continue; }
      const ihdr = new Uint8Array(ihdrRaw);
      const idv = new DataView(ihdr.buffer);
      idv.setUint32(0, f.w); idv.setUint32(4, f.h);
      const body = concatBytes(
        chunkBytes("IHDR", ihdr),
        ...plte.map((c) => chunkBytes(c.type, c.data)),
        chunkBytes("IDAT", concatBytes(...f.data)),
        chunkBytes("IEND", new Uint8Array(0)),
      );
      const png = concatBytes(Uint8Array.from(PNG_SIG), body);
      const delay = f.delayDen ? (f.delayNum / f.delayDen * 1000).toFixed(0) : (f.delayNum * 10) + "";
      rows.push(`帧 ${i + 1}: ${f.w}×${f.h} @(${f.x},${f.y})  延时 ${delay}ms  dispose=${f.dispose} blend=${f.blend}  ${fmtSize(png.length)}`);
      files.push({ name: `frame_${String(i + 1).padStart(3, "0")}.png`, mime: "image/png", bytes: png });
    }
    return { text: rows.join("\n") + "\n\n已导出各帧 PNG（下载后逐帧看即可；眼皮文字类记得做对比度拉伸）。", files };
  },
});

function chunkBytes(type, data) {
  const t = strBytes(type);
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, data.length);
  const crcBuf = new Uint8Array(4);
  new DataView(crcBuf.buffer).setUint32(0, crc32(concatBytes(t, data)));
  return concatBytes(len, t, data, crcBuf);
}

/* ================= JPEG ================= */
function parseJpeg(bytes) {
  const segs = [];
  let off = 2;
  while (off + 4 <= bytes.length) {
    if (bytes[off] !== 0xff) break;
    const marker = bytes[off + 1];
    if (marker === 0xd8 || marker === 0xd9) { segs.push({ marker, off, len: 0 }); off += 2; continue; }
    const len = (bytes[off + 2] << 8) | bytes[off + 3];
    segs.push({ marker, off, len, data: bytes.subarray(off + 4, off + 2 + len) });
    if (marker === 0xda) break; // SOS 后是熵编码数据
    off += 2 + len;
  }
  return segs;
}

const EXIF_TAGS = {
  0x010f: "Make", 0x0110: "Model", 0x0112: "Orientation", 0x0131: "Software", 0x0132: "DateTime",
  0x9003: "DateTimeOriginal", 0x8298: "Copyright", 0x9286: "UserComment", 0x010e: "ImageDescription",
  0x8825: "GPSInfo", 0x8769: "ExifIFD", 0xa002: "PixelXDimension", 0xa003: "PixelYDimension",
};

function parseExif(data) {
  // data 以 "Exif\0\0" 开头
  const tiff = data.subarray(6);
  const dv = new DataView(tiff.buffer, tiff.byteOffset, tiff.byteLength);
  if (tiff.length < 8) return null;
  const le = tiff[0] === 0x49;
  const u16 = (o) => dv.getUint16(o, le);
  const u32 = (o) => dv.getUint32(o, le);
  if (u16(2) !== 0x2a) return null;
  let ifd = u32(4);
  const out = [];
  const readIfd = (offset, prefix) => {
    if (offset + 2 > tiff.length) return;
    const n = u16(offset);
    for (let i = 0; i < n; i++) {
      const e = offset + 2 + i * 12;
      if (e + 12 > tiff.length) break;
      const tag = u16(e), type = u16(e + 2), count = u32(e + 4);
      const size = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8 }[type] || 1;
      const total = size * count;
      let valOff = total <= 4 ? e + 8 : u32(e + 8);
      let val = "";
      try {
        if (type === 2) val = bytesStr(tiff.subarray(valOff, valOff + count)).replace(/\0+$/, "");
        else if (type === 3) val = [...Array(Math.min(count, 8))].map((_, k) => u16(valOff + k * 2)).join(",");
        else if (type === 4) val = [...Array(Math.min(count, 8))].map((_, k) => u32(valOff + k * 4)).join(",");
        else if (type === 1) val = hexOf(tiff.subarray(valOff, valOff + Math.min(count, 32)));
        else if (type === 5) val = "rational";
        else val = hexOf(tiff.subarray(valOff, valOff + Math.min(total, 32)));
      } catch { val = "(越界)"; }
      const name = prefix + (EXIF_TAGS[tag] || ("0x" + tag.toString(16)));
      out.push(`${name} = ${String(val).slice(0, 200)}`);
      if (tag === 0x8769 && type === 4) readIfd(u32(e + 8), "Exif.");
      if (tag === 0x8825 && type === 4) readIfd(u32(e + 8), "GPS.");
    }
  };
  readIfd(ifd, "");
  return out;
}

register({
  id: "jpeg-info",
  cat: "imgforensic",
  name: "JPEG 结构与 EXIF",
  desc: "列出 JPEG 段、EXIF 全部可读字段（相机/时间/GPS/UserComment）、APP 段内文本，以及文件尾部附加数据。",
  tags: ["forensic", "hot"],
  kind: "file",
  runFile: async (bytes) => {
    if (bytes[0] !== 0xff || bytes[1] !== 0xd8) throw new Error("不是 JPEG（缺少 FFD8）");
    const segs = parseJpeg(bytes);
    const rows = [];
    let exif = null, comment = "";
    for (const s of segs) {
      const name = { 0xd8: "SOI", 0xd9: "EOI", 0xe0: "APP0/JFIF", 0xe1: "APP1/EXIF", 0xe2: "APP2", 0xed: "APP13/Photoshop", 0xee: "APP14/Adobe", 0xfe: "COM", 0xda: "SOS", 0xdb: "DQT", 0xc0: "SOF0", 0xc2: "SOF2", 0xc4: "DHT", 0xdd: "DRI" }[s.marker] || ("0x" + s.marker.toString(16));
      rows.push(`${name.padEnd(14)} @0x${s.off.toString(16).padStart(6, "0")} len=${s.len}`);
      if (s.marker === 0xe1 && s.data && bytesStr(s.data.subarray(0, 4)) === "Exif") exif = parseExif(s.data);
      if (s.marker === 0xfe && s.data) comment += bytesStr(s.data);
      if ((s.marker === 0xe1 || s.marker === 0xe2 || s.marker === 0xed) && s.data) {
        const txt = bytesStr(s.data.subarray(0, 200)).replace(/[^\x20-\x7e]/g, "·");
        if (/[a-zA-Z]{4,}/.test(txt)) rows.push(`    ↳ 可读片段：${txt}`);
      }
    }
    // 找 FFD9 位置
    let eoi = -1;
    for (let i = bytes.length - 2; i > 0; i--) if (bytes[i] === 0xff && bytes[i + 1] === 0xd9) { eoi = i; break; }
    const trailing = eoi >= 0 ? bytes.length - (eoi + 2) : -1;
    let tail = "";
    if (trailing > 0) {
      const zone = bytes.subarray(eoi + 2);
      const win = zone.subarray(0, 1024);
      // 尾部常被 0x0a / 0x00 / 0xff 填充到几百字节，真正的信息在后面。
      // 先把填充去掉，再把可打印串单独抽出来，避免「窗口太短看不到 flag」。
      const runs = [];
      let cur = "";
      for (const b of zone) {
        if (b >= 0x20 && b < 0x7f) cur += String.fromCharCode(b);
        else { if (cur.length >= 4) runs.push(cur); cur = ""; }
        if (runs.length >= 200) break;
      }
      if (cur.length >= 4) runs.push(cur);
      const nonPad = [];
      for (let i = 0; i < zone.length; i++) {
        const b = zone[i];
        if (b !== 0x00 && b !== 0x0a && b !== 0x0d && b !== 0xff) nonPad.push(i);
      }
      const firstReal = nonPad.length ? nonPad[0] : -1;
      tail = [
        "",
        `⚠ FFD9 之后还有 ${trailing} 字节附加数据`,
        firstReal >= 0 ? `  首个非填充字节位于 EOI 后第 ${firstReal} 字节` : "  全部为填充字节（00/0A/0D/FF）",
        runs.length ? "  可打印串：" + runs.slice(0, 12).map((s) => `「${s.slice(0, 120)}」`).join(" ") : "  无可打印串",
        "  前 256 字节 hex：",
        hexOf(win.subarray(0, 256)),
      ].join("\n");
    }
    return {
      text: [`文件大小 ${fmtSize(bytes.length)}`, "", rows.join("\n"), "",
        exif ? "EXIF：\n" + exif.join("\n") : "无 EXIF",
        comment ? "\nCOM 注释：" + comment : "", tail].join("\n"),
    };
  },
});

/* ================= LSB / 位平面 / 色道 ================= */
const CH_LABEL = { r: "R", g: "G", b: "B", a: "A" };

register({
  id: "lsb-extract",
  cat: "imgstego",
  name: "LSB 隐写提取",
  desc: "按通道取最低位重组比特：可单通道、按 RGB 顺序交错、指定位平面与位序，输出文本与原始字节。",
  tags: ["stego", "hot"],
  kind: "file",
  params: [
    { key: "channels", label: "通道", type: "select", default: "rgb", options: [
      { value: "r", label: "仅 R" }, { value: "g", label: "仅 G" }, { value: "b", label: "仅 B" },
      { value: "a", label: "仅 A" }, { value: "rgb", label: "R→G→B 交错" }, { value: "bgr", label: "B→G→R 交错" },
    ] },
    { key: "bit", label: "取第几位（0=LSB）", type: "number", default: 0 },
    { key: "msb", label: "位序 MSB 优先", type: "bool", default: true },
    { key: "limit", label: "最多读取字节", type: "number", default: 100000 },
  ],
  runFile: async (bytes, p, ctx) => {
    const { img } = await blobImage(bytes, ctx.type || "image/png");
    const { data } = imageDataOf(img);
    const px = data.data;
    const order = p.channels === "rgb" ? [0, 1, 2] : p.channels === "bgr" ? [2, 1, 0] : [{ r: 0, g: 1, b: 2, a: 3 }[p.channels]];
    const bit = Math.max(0, Math.min(7, Number(p.bit) || 0));
    const maxBytes = Number(p.limit) || 100000;
    const bits = [];
    for (let i = 0; i < px.length && bits.length < maxBytes * 8; i += 4) {
      for (const ch of order) bits.push((px[i + ch] >> bit) & 1);
    }
    const out = [];
    for (let i = 0; i + 8 <= bits.length && out.length < maxBytes; i += 8) {
      let v = 0;
      for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + (p.msb ? j : 7 - j)];
      out.push(v);
    }
    const bin = Uint8Array.from(out);
    const head = `图像 ${data.width}×${data.height}  通道 ${order.map((c) => CH_LABEL[{ 0: "r", 1: "g", 2: "b", 3: "a" }[c]] || c).join("")}  第 ${bit} 位  抽出 ${bin.length} 字节`;
    return {
      text: [head, "", bytePreview(bin, 4000), "", "[文件头判定] " + guessMagic(bin)].join("\n"),
      files: [{ name: "lsb_out.bin", mime: "application/octet-stream", bytes: bin }],
    };
  },
});

function guessMagic(b) {
  const h = hexOf(b.subarray(0, 8));
  if (h.startsWith("89504e47")) return "PNG 图像 → 说明藏了一张图，保存 bin 改名 .png";
  if (h.startsWith("ffd8ff")) return "JPEG 图像";
  if (h.startsWith("504b0304")) return "ZIP 压缩包";
  if (h.startsWith("47494638")) return "GIF 图像";
  if (h.startsWith("25504446")) return "PDF 文档";
  if (h.startsWith("424d")) return "BMP 图像";
  if (h.startsWith("52494646")) return "RIFF（WAV/AVI）";
  if (h.startsWith("666c6167") || h.startsWith("464c4147")) return "疑似 flag 明文";
  return "未知（hex " + h + "）";
}

register({
  id: "bit-plane",
  cat: "imgstego",
  name: "位平面视图",
  desc: "把指定通道的第 N 位抽成黑白图，位平面隐写（文字/图案只在一个平面上）一放大即现形。",
  tags: ["stego", "hot"],
  kind: "file",
  params: [
    { key: "ch", label: "通道", type: "select", default: "r", options: [
      { value: "r", label: "R" }, { value: "g", label: "G" }, { value: "b", label: "B" }, { value: "gray", label: "亮度" },
    ] },
    { key: "bit", label: "位（0..7）", type: "number", default: 0 },
    { key: "invert", label: "反色", type: "bool", default: false },
    { key: "scale", label: "放大倍数", type: "number", default: 1 },
  ],
  runFile: async (bytes, p, ctx) => {
    const { img } = await blobImage(bytes, ctx.type || "image/png");
    const { data, w, h } = imageDataOf(img);
    const bit = Math.max(0, Math.min(7, Number(p.bit) || 0));
    const chIdx = { r: 0, g: 1, b: 2 }[p.ch];
    const out = new ImageData(w, h);
    for (let i = 0; i < data.data.length; i += 4) {
      let v;
      if (chIdx === undefined) v = (data.data[i] * 299 + data.data[i + 1] * 587 + data.data[i + 2] * 114) / 1000;
      else v = data.data[i + chIdx];
      let bitv = (v >> bit) & 1;
      if (p.invert) bitv = 1 - bitv;
      const c = bitv ? 255 : 0;
      out.data[i] = out.data[i + 1] = out.data[i + 2] = c;
      out.data[i + 3] = 255;
    }
    const png = await pngBytesFromImageData(out, w, h);
    return {
      text: `位平面 ${p.ch} bit${bit}   ${w}×${h}（下载后在图上放大查看；勾选反色可让深色文字变亮）`,
      files: [{ name: `plane_${p.ch}_bit${bit}.png`, mime: "image/png", bytes: png }],
    };
  },
});

register({
  id: "stegsolve-channels",
  cat: "imgstego",
  name: "色道运算（StegSolve 式）",
  desc: "R/G/B 通道抽取与两通道相减/相加（R-G、B-G、R+B-G 等），专治「差异只在某个色差里」的题。",
  tags: ["stego", "hot"],
  kind: "file",
  params: [{ key: "expr", label: "运算", type: "select", default: "r-g", options: [
    { value: "r", label: "仅 R" }, { value: "g", label: "仅 G" }, { value: "b", label: "仅 B" },
    { value: "r-g", label: "R - G" }, { value: "g-r", label: "G - R" }, { value: "b-g", label: "B - G" },
    { value: "r+g-b", label: "R + G - B" }, { value: "rgb-xor", label: "R xor G xor B" },
    { value: "gray", label: "灰度" },
  ] }],
  runFile: async (bytes, p, ctx) => {
    const { img } = await blobImage(bytes, ctx.type || "image/png");
    const { data, w, h } = imageDataOf(img);
    const out = new ImageData(w, h);
    const d = data.data;
    for (let i = 0; i < d.length; i += 4) {
      const r = d[i], g = d[i + 1], b = d[i + 2];
      let v = 0;
      switch (p.expr) {
        case "r": v = r; break;
        case "g": v = g; break;
        case "b": v = b; break;
        case "r-g": v = Math.abs(r - g) * 2; break;
        case "g-r": v = Math.abs(g - r) * 2; break;
        case "b-g": v = Math.abs(b - g) * 2; break;
        case "r+g-b": v = (r + g - b); break;
        case "rgb-xor": v = r ^ g ^ b; break;
        default: v = (r * 299 + g * 587 + b * 114) / 1000;
      }
      v = Math.max(0, Math.min(255, Math.round(v)));
      out.data[i] = out.data[i + 1] = out.data[i + 2] = v;
      out.data[i + 3] = 255;
    }
    const png = await pngBytesFromImageData(out, w, h);
    return { text: `色道运算 ${p.expr} 完成，${w}×${h}`, files: [{ name: `channel_${p.expr}.png`, mime: "image/png", bytes: png }] };
  },
});

register({
  id: "image-diff",
  cat: "imgstego",
  name: "双图差异 / 盲水印相减",
  desc: "两张同尺寸图逐像素求差（放大差值），用于原图-隐写图对比、盲水印肉眼化。",
  kind: "file",
  fileCount: 2,
  params: [{ key: "gain", label: "差值放大", type: "number", default: 20 }],
  runFile: async (bytes, p, ctx) => {
    if (!ctx.file2) throw new Error("需要第二张图：请在第二个槽位放入对比图");
    const a = imageDataOf((await blobImage(bytes)).img);
    const b = imageDataOf((await blobImage(ctx.file2)).img);
    if (a.w !== b.w || a.h !== b.h) {
      return { text: `尺寸不同：${a.w}×${a.h} vs ${b.w}×${b.h}\n请先裁剪/缩放到同尺寸（可用外部工具），或先用「PNG 块解析」核对。` };
    }
    const out = new ImageData(a.w, a.h);
    const gain = Number(p.gain) || 20;
    let maxDiff = 0;
    for (let i = 0; i < a.data.data.length; i += 4) {
      for (let k = 0; k < 3; k++) {
        const dv = Math.abs(a.data.data[i + k] - b.data.data[i + k]) * gain;
        maxDiff = Math.max(maxDiff, Math.abs(a.data.data[i + k] - b.data.data[i + k]));
        out.data[i + k] = Math.min(255, dv);
      }
      out.data[i + 3] = 255;
    }
    const png = await pngBytesFromImageData(out, a.w, a.h);
    return {
      text: `尺寸 ${a.w}×${a.h}，最大单通道差值 ${maxDiff}（放大 ${gain}×）\n差值全 0 → 两图像素完全一致（差异不在像素层）`,
      files: [{ name: "diff.png", mime: "image/png", bytes: png }],
    };
  },
});

/* ================= GIF ================= */
function lzwDecode(minCodeSize, data, pixelCount) {
  const clear = 1 << minCodeSize, eoi = clear + 1;
  let codeSize = minCodeSize + 1, next = eoi + 1;
  let dict = [];
  const reset = () => {
    dict = [];
    for (let i = 0; i < clear; i++) dict[i] = [i];
    dict[clear] = []; dict[eoi] = [];
    codeSize = minCodeSize + 1; next = eoi + 1;
  };
  reset();
  const out = [];
  let bitBuf = 0, bitCnt = 0, prev = null, pos = 0;
  while (pos < data.length && out.length < pixelCount) {
    while (bitCnt < codeSize && pos < data.length) { bitBuf |= data[pos++] << bitCnt; bitCnt += 8; }
    if (bitCnt < codeSize) break;
    const code = bitBuf & ((1 << codeSize) - 1);
    bitBuf >>= codeSize; bitCnt -= codeSize;
    if (code === clear) { reset(); prev = null; continue; }
    if (code === eoi) break;
    let entry;
    if (code < next && dict[code] && dict[code].length) entry = dict[code];
    else if (prev) entry = [...prev, prev[0]];
    else break;
    out.push(...entry);
    if (prev && next < 4096) {
      dict[next++] = [...prev, entry[0]];
      if (next === (1 << codeSize) && codeSize < 12) codeSize++;
    }
    prev = entry;
  }
  return out;
}

export function parseGif(bytes) {
  if (bytesStr(bytes.subarray(0, 6)) !== "GIF89a" && bytesStr(bytes.subarray(0, 6)) !== "GIF87a") throw new Error("不是 GIF");
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const w = dv.getUint16(6, true), h = dv.getUint16(8, true);
  const packed = bytes[10];
  let off = 13;
  let gct = null;
  if (packed & 0x80) {
    const size = 2 ** ((packed & 7) + 1);
    gct = bytes.subarray(off, off + size * 3);
    off += size * 3;
  }
  const frames = [];
  let delayAcc = 0;
  while (off < bytes.length) {
    const b = bytes[off];
    if (b === 0x3b) break;
    if (b === 0x21) {
      const label = bytes[off + 1];
      off += 2;
      if (label === 0xf9) {
        const size = bytes[off];
        const flags = bytes[off + 1];
        const delay = dv.getUint16(off + 2, true);
        const transparentIdx = bytes[off + 4];
        frames.push({ delay, dispose: (flags >> 2) & 7, transparent: (flags & 1) ? transparentIdx : -1 });
        // 跳过子块
        off += size + 1;
        while (bytes[off] !== 0) off += bytes[off] + 1;
        off++;
        continue;
      }
      // 其他扩展：从 size 字节开始逐个子块跳过
      while (off < bytes.length && bytes[off] !== 0) off += bytes[off] + 1;
      off++;
      continue;
    }
    if (b === 0x2c) {
      const fx = dv.getUint16(off + 1, true), fy = dv.getUint16(off + 3, true);
      const fw = dv.getUint16(off + 5, true), fh = dv.getUint16(off + 7, true);
      const fl = bytes[off + 9];
      let lct = null;
      off += 10;
      if (fl & 0x80) {
        const size = 2 ** ((fl & 7) + 1);
        lct = bytes.subarray(off, off + size * 3);
        off += size * 3;
      }
      const minCode = bytes[off++];
      const blocks = [];
      while (bytes[off] !== 0) { const n = bytes[off]; blocks.push(bytes.subarray(off + 1, off + 1 + n)); off += n + 1; }
      off++;
      const data = concatBytes(...blocks);
      const indices = lzwDecode(minCode, data, fw * fh);
      const meta = frames[frames.length - 1] && frames[frames.length - 1].indices === undefined ? frames[frames.length - 1] : null;
      const f = meta || {};
      frames[frames.length - 1] = { ...f, fx, fy, fw, fh, indices, lct, interlaced: !!(fl & 0x40), delay: f.delay || 0, dispose: f.dispose || 0, transparent: f.transparent ?? -1 };
      delayAcc += f.delay || 0;
      continue;
    }
    off++;
  }
  return { w, h, gct, frames: frames.filter((f) => f.indices), loop: true, totalDelay: delayAcc };
}

async function gifFramesToPngs(parsed, max) {
  const { w, h, gct, frames } = parsed;
  const files = [];
  const rows = [];
  const canvas = document.createElement("canvas");
  canvas.width = w; canvas.height = h;
  const ctx = canvas.getContext("2d");
  let prevImage = null;
  const n = Math.min(frames.length, max || 60);
  for (let i = 0; i < n; i++) {
    const f = frames[i];
    if (!f) continue;
    const pal = f.lct || gct;
    if (!pal) { rows.push(`帧 ${i + 1}: 无调色板`); continue; }
    if (i === 0) ctx.clearRect(0, 0, w, h);
    const imgData = ctx.getImageData(0, 0, w, h);
    const buf = imgData.data;
    for (let y = 0; y < f.fh; y++) {
      for (let x = 0; x < f.fw; x++) {
        const idx = f.indices[y * f.fw + x];
        if (idx === undefined) continue;
        if (idx === f.transparent) continue;
        const px = ((f.fy + y) * w + (f.fx + x)) * 4;
        buf[px] = pal[idx * 3];
        buf[px + 1] = pal[idx * 3 + 1];
        buf[px + 2] = pal[idx * 3 + 2];
        buf[px + 3] = 255;
      }
    }
    ctx.putImageData(imgData, 0, 0);
    const blob = await new Promise((r) => canvas.toBlob(r, "image/png"));
    const bytes = new Uint8Array(await blob.arrayBuffer());
    files.push({ name: `gif_${String(i + 1).padStart(3, "0")}.png`, mime: "image/png", bytes });
    rows.push(`帧 ${i + 1}: ${f.fw}×${f.fh} @(${f.fx},${f.fy})  延时 ${f.delay * 10}ms  dispose=${f.dispose}  透明色 ${f.transparent}`);
    if (f.dispose === 2) { ctx.fillStyle = "#000"; ctx.fillRect(f.fx, f.fy, f.fw, f.fh); }
    if (f.dispose === 3 && prevImage) ctx.putImageData(prevImage, 0, 0);
    prevImage = ctx.getImageData(0, 0, w, h);
  }
  return { files, rows, total: frames.length };
}

register({
  id: "gif-frames",
  cat: "video",
  name: "GIF 帧提取 / 时序",
  desc: "解析 GIF 全部帧（含局部帧、透明色、disposal），导出 PNG；报告每帧延时与脏矩形，便于找「某帧才有的字」。",
  tags: ["stego", "hot"],
  kind: "file",
  params: [{ key: "max", label: "最多导出帧", type: "number", default: 60 }],
  runFile: async (bytes, p) => {
    const parsed = parseGif(bytes);
    const { files, rows, total } = await gifFramesToPngs(parsed, Number(p.max) || 60);
    return {
      text: [`GIF ${parsed.w}×${parsed.h}，共 ${total} 帧，总时长 ${(parsed.totalDelay * 10 / 1000).toFixed(2)}s`, "", ...rows,
        "", "已导出 PNG 帧；找文字时优先看「尺寸很小的脏矩形帧」（通常只覆盖文字区域）。"].join("\n"),
      files,
    };
  },
});

register({
  id: "gif-meta",
  cat: "video",
  name: "GIF 结构速览",
  desc: "不导出图片，只列帧数/尺寸/延时/全局调色板/尾部附加数据，快速判断是不是动图题。",
  kind: "file",
  runFile: async (bytes) => {
    const parsed = parseGif(bytes);
    let eoi = -1;
    for (let i = bytes.length - 1; i >= 0; i--) if (bytes[i] === 0x3b) { eoi = i; break; }
    const trailing = eoi >= 0 ? bytes.length - (eoi + 1) : -1;
    return {
      text: [
        `GIF${bytesStr(bytes.subarray(3, 6))} ${parsed.w}×${parsed.h}`,
        `帧数 ${parsed.frames.length}，总延时 ${(parsed.totalDelay * 10 / 1000).toFixed(2)}s`,
        `全局调色板 ${parsed.gct ? parsed.gct.length / 3 + " 色" : "无"}`,
        parsed.frames.map((f, i) => `  #${i + 1} ${f.fw}×${f.fh}@(${f.fx},${f.fy}) ${f.delay * 10}ms`).slice(0, 40).join("\n"),
        trailing > 0 ? `⚠ 文件尾（0x3B）之后 ${trailing} 字节附加数据` : "尾部无附加数据",
      ].join("\n"),
    };
  },
});

/* ================= ZigZag 逐像素重排（ISCTF2025「小蓝鲨的二维码」一类） ================= */
/** 按 JPEG 对角扫描顺序生成「第 i 个样本对应的行优先下标」 */
function zigzagOrder(w, h) {
  const order = new Int32Array(w * h);
  let k = 0;
  for (let s = 0; s <= w + h - 2; s++) {
    if (s % 2 === 0) {
      const x0 = Math.max(0, s - h + 1), x1 = Math.min(s, w - 1);
      for (let x = x0; x <= x1; x++) order[k++] = (s - x) * w + x;   // 左下 → 右上
    } else {
      const y0 = Math.max(0, s - w + 1), y1 = Math.min(s, h - 1);
      for (let y = y0; y <= y1; y++) order[k++] = y * w + (s - y);   // 右上 → 左下
    }
  }
  return order;
}

register({
  id: "img-zigzag",
  cat: "imgforensic",
  name: "ZigZag 扫描重排",
  desc: "按 JPEG 对角 ZigZag 顺序重排像素。二维码/图片被打散成满屏雪花时用「还原」；怀疑像素是按行铺成对角流时用「打散」。两个方向严格互逆，各试一次即可定案。",
  tags: ["stego", "hot"],
  kind: "file",
  params: [
    { key: "dir", label: "方向", type: "select", default: "unzigzag", options: [
      { value: "unzigzag", label: "还原：把对角流按 ZigZag 位置回填" },
      { value: "zigzag", label: "打散：按 ZigZag 顺序读成行优先" },
    ] },
    { key: "flip", label: "先翻转", type: "select", default: "none", options: [
      { value: "none", label: "不翻转" },
      { value: "h", label: "水平" },
      { value: "v", label: "垂直" },
      { value: "hv", label: "水平 + 垂直" },
    ] },
  ],
  runFile: async (bytes, p) => {
    const { img } = await blobImage(bytes);
    const { data, w, h } = imageDataOf(img);
    const src = data.data;
    const flip = p.flip || "none";
    const s2 = new Uint8ClampedArray(src.length);
    if (flip === "none") {
      s2.set(src);
    } else {
      for (let y = 0; y < h; y++) {
        for (let x = 0; x < w; x++) {
          const sx = flip.includes("h") ? w - 1 - x : x;
          const sy = flip.includes("v") ? h - 1 - y : y;
          s2.set(src.subarray((sy * w + sx) * 4, (sy * w + sx) * 4 + 4), (y * w + x) * 4);
        }
      }
    }
    const order = zigzagOrder(w, h);
    const out = new Uint8ClampedArray(src.length);
    if (p.dir === "zigzag") {
      for (let i = 0; i < w * h; i++) out.set(s2.subarray(order[i] * 4, order[i] * 4 + 4), i * 4);
    } else {
      for (let i = 0; i < w * h; i++) out.set(s2.subarray(i * 4, i * 4 + 4), order[i] * 4);
    }
    const png = await pngBytesFromImageData(new ImageData(out, w, h), w, h);
    return {
      text: [
        `${w}×${h}，方向 ${p.dir === "zigzag" ? "打散（行优先 → ZigZag）" : "还原（ZigZag → 行优先）"}，翻转 ${flip}`,
        "",
        "已输出 PNG。ZigZag 有多个变体：起点从右上开始、行列互换（先转置再扫）、蛇形是另一套顺序。",
        "本操作不通时按顺序试：① 切到另一方向；② 翻转 h / v / hv 各试一次；③ 把原图转 90° 再来。二维码还原后直接丢「二维码 / 条码」分类扫码。",
      ].join("\n"),
      files: [{ name: `zigzag_${p.dir}_${flip}.png`, mime: "image/png", bytes: png }],
    };
  },
});

/* ================= 通道运算 / 颜色反转（二维码反色、通道拆合） ================= */
register({
  id: "img-channel-ops",
  cat: "imgforensic",
  name: "通道运算 / 颜色反转",
  desc: "整图逐像素处理：反色（白底二维码、暗色截图首选）、灰度、阈值二值化、R↔B 互换、单通道抽取。二维码扫不出时先来这里把对比度拉正。",
  tags: ["stego"],
  kind: "file",
  params: [
    { key: "op", label: "运算", type: "select", default: "invert", options: [
      { value: "invert", label: "反色（255 - 值）" },
      { value: "gray", label: "灰度（BT.601 亮度）" },
      { value: "threshold", label: "阈值二值化" },
      { value: "swap-rb", label: "R ↔ B 互换" },
      { value: "extract-r", label: "只留 R 通道" },
      { value: "extract-g", label: "只留 G 通道" },
      { value: "extract-b", label: "只留 B 通道" },
    ] },
    { key: "th", label: "阈值（二值化用，0-255）", type: "number", default: 128 },
  ],
  runFile: async (bytes, p) => {
    const op = p.op || "invert";
    const th = Math.min(255, Math.max(0, Number(p.th) || 128));
    const { img } = await blobImage(bytes);
    const { data, w, h } = imageDataOf(img);
    const d = data.data;
    let changed = 0;
    for (let i = 0; i < d.length; i += 4) {
      let r = d[i], g = d[i + 1], b = d[i + 2];
      const before = (r << 16) | (g << 8) | b;
      if (op === "invert") { r = 255 - r; g = 255 - g; b = 255 - b; }
      else if (op === "gray" || op === "threshold") {
        const y = (0.299 * r + 0.587 * g + 0.114 * b) | 0;
        const v = op === "threshold" ? (y > th ? 255 : 0) : y;
        r = g = b = v;
      } else if (op === "swap-rb") { const t = r; r = b; b = t; }
      else if (op === "extract-r") { g = b = r; }
      else if (op === "extract-g") { r = b = g; }
      else if (op === "extract-b") { r = g = b; }
      d[i] = r; d[i + 1] = g; d[i + 2] = b;
      if (((r << 16) | (g << 8) | b) !== before) changed++;
    }
    const png = await pngBytesFromImageData(data, w, h);
    const label = { invert: "反色", gray: "灰度", threshold: `二值化(>${th})`, "swap-rb": "R↔B", "extract-r": "R", "extract-g": "G", "extract-b": "B" }[op] || op;
    return {
      text: [
        `${w}×${h}，${label}，改动像素 ${changed} / ${w * h}（${(changed / (w * h) * 100).toFixed(1)}%）`,
        "",
        changed === 0 ? "⚠ 一个像素都没变：这项运算对该图无效，换一个 op 或确认图片本身不是纯色。" : "已输出 PNG。",
        "二维码类：反色后仍扫不出，就试「二值化」并调阈值（先 128，再 100 / 160）；还不够就回「图像分析 / 取证」做 ZigZag 或位平面。",
      ].join("\n"),
      files: [{ name: `${op}.png`, mime: "image/png", bytes: png }],
    };
  },
});
