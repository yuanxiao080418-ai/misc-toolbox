/*
 * audio.js — 音频隐写 / 分析：WAV 结构、采样 LSB、频谱图、MP3 帧与 ID3、MP3Stego 内置提取、DeepSound/MP3Stego 指引。
 */
import {
  strBytes, bytesStr, hexOf, fmtSize, concatBytes, printableRatio, looksLikeText, bytePreview, esc,
} from "./util.js";
import { register } from "./registry.js";

/* ---------------- WAV ---------------- */
export function parseWav(bytes) {
  if (bytesStr(bytes.subarray(0, 4)) !== "RIFF" || bytesStr(bytes.subarray(8, 12)) !== "WAVE") throw new Error("不是 WAV（RIFF/WAVE）");
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let off = 12;
  const chunks = [];
  while (off + 8 <= bytes.length) {
    const id = bytesStr(bytes.subarray(off, off + 4));
    const size = dv.getUint32(off + 4, true);
    chunks.push({ id, size, off: off + 8 });
    off += 8 + size + (size % 2);
  }
  const fmt = chunks.find((c) => c.id === "fmt ");
  const info = fmt ? {
    format: dv.getUint16(fmt.off, true), channels: dv.getUint16(fmt.off + 2, true),
    rate: dv.getUint32(fmt.off + 4, true), bits: dv.getUint16(fmt.off + 14, true),
  } : {};
  info.duration = info.rate ? (chunks.find((c) => c.id === "data")?.size || 0) / (info.rate * info.channels * (info.bits / 8)) : 0;
  return { chunks, info };
}

register({
  id: "wav-info",
  cat: "audio",
  name: "WAV 结构解析",
  desc: "RIFF 块清单（fmt/data/LIST/INFO…）、采样率/位深/声道/时长，并检测 data 块之后的附加数据。",
  tags: ["hot"],
  kind: "file",
  runFile: async (bytes, p, ctx) => {
    const { chunks, info } = parseWav(bytes);
    const dataChunk = chunks.find((c) => c.id === "data");
    const end = dataChunk ? dataChunk.off + dataChunk.size : bytes.length;
    const trailing = bytes.length - end;
    return {
      text: [
        `WAV ${ctx.name || ""}  ${fmtSize(bytes.length)}`,
        `格式 ${info.format === 1 ? "PCM" : info.format === 3 ? "IEEE float" : info.format}　${info.channels} 声道　${info.rate} Hz　${info.bits} bit　时长 ${info.duration.toFixed(2)}s`,
        "",
        "块：",
        ...chunks.map((c) => `  ${c.id}  ${fmtSize(c.size)}  @0x${c.off.toString(16)}`),
        trailing > 0 ? `\n⚠ data 块之后还有 ${trailing} 字节：${hexOf(bytes.subarray(end, end + 64))}` : "\ndata 之后无附加数据",
        "",
        "下一步：LSB → 「音频 LSB 提取」；频谱藏图 → 「音频频谱图」；加密音频 → 「steghide 提取」（wav 支持）。",
      ].join("\n"),
    };
  },
});

register({
  id: "audio-lsb",
  cat: "audio",
  name: "音频 LSB 提取",
  desc: "从 16/24/32 位 PCM 采样的最低位（或指定比特面）重组字节，左右声道可分别或交错。",
  tags: ["stego", "hot"],
  kind: "file",
  params: [
    { key: "bit", label: "取第几位（0=LSB）", type: "number", default: 0 },
    { key: "ch", label: "声道", type: "select", default: "all", options: [
      { value: "all", label: "全部交错" }, { value: "0", label: "左/单声道" }, { value: "1", label: "右声道" },
    ] },
    { key: "msb", label: "位序 MSB 优先", type: "bool", default: true },
    { key: "limit", label: "最多输出字节", type: "number", default: 200000 },
  ],
  runFile: async (bytes, p) => {
    const { info, chunks } = parseWav(bytes);
    const data = chunks.find((c) => c.id === "data");
    if (!data) throw new Error("找不到 data 块");
    const bps = info.bits / 8;
    if (![1, 2, 3, 4].includes(bps)) throw new Error("位深 " + info.bits + " 不支持");
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const ch = info.channels;
    const wantCh = p.ch === "all" ? null : Number(p.ch);
    const bit = Math.max(0, Math.min(info.bits - 1, Number(p.bit) || 0));
    const bits = [];
    const limit = Number(p.limit) || 200000;
    let sampleIdx = 0;
    for (let off = data.off; off + bps <= data.off + data.size && bits.length < limit * 8; off += bps, sampleIdx++) {
      if (wantCh !== null && sampleIdx % ch !== wantCh) continue;
      let v;
      if (bps === 1) v = bytes[off];
      else if (bps === 2) v = dv.getInt16(off, true);
      else if (bps === 3) v = bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16);
      else v = dv.getInt32(off, true);
      bits.push((v >> bit) & 1);
    }
    const out = [];
    for (let i = 0; i + 8 <= bits.length && out.length < limit; i += 8) {
      let v = 0;
      for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + (p.msb ? j : 7 - j)];
      out.push(v);
    }
    const bin = Uint8Array.from(out);
    return {
      text: `采样 ${sampleIdx}，取第 ${bit} 位，${ch} 声道 → ${bin.length} 字节\n\n` +
        bytePreview(bin, 3000) + `\n\n文件头：${hexOf(bin.subarray(0, 8))}`,
      files: [{ name: "audio_lsb.bin", mime: "application/octet-stream", bytes: bin }],
    };
  },
});

/* ---------------- 频谱图 ---------------- */
function fft(re, im) {
  const n = re.length;
  for (let i = 1, j = 0; i < n; i++) {
    let bit = n >> 1;
    for (; j & bit; bit >>= 1) j ^= bit;
    j ^= bit;
    if (i < j) { [re[i], re[j]] = [re[j], re[i]]; [im[i], im[j]] = [im[j], im[i]]; }
  }
  for (let len = 2; len <= n; len <<= 1) {
    const ang = -2 * Math.PI / len;
    const wr = Math.cos(ang), wi = Math.sin(ang);
    for (let i = 0; i < n; i += len) {
      let cwr = 1, cwi = 0;
      for (let k = 0; k < len / 2; k++) {
        const ur = re[i + k], ui = im[i + k];
        const vr = re[i + k + len / 2] * cwr - im[i + k + len / 2] * cwi;
        const vi = re[i + k + len / 2] * cwi + im[i + k + len / 2] * cwr;
        re[i + k] = ur + vr; im[i + k] = ui + vi;
        re[i + k + len / 2] = ur - vr; im[i + k + len / 2] = ui - vi;
        const nwr = cwr * wr - cwi * wi;
        cwi = cwr * wi + cwi * wr; cwr = nwr;
      }
    }
  }
}

register({
  id: "spectrogram",
  cat: "audio",
  name: "音频频谱图",
  desc: "FFT 生成频谱瀑布图并导出 PNG：频谱写字、隐藏图像题一图看穿。可调窗口、增益、频率上限。",
  tags: ["hot", "stego"],
  kind: "file",
  params: [
    { key: "win", label: "FFT 窗口", type: "select", default: "2048", options: [
      { value: "512", label: "512（时间细）" }, { value: "1024", label: "1024" },
      { value: "2048", label: "2048（默认）" }, { value: "4096", label: "4096（频率细）" },
    ] },
    { key: "gain", label: "增益（dB 偏移）", type: "number", default: 40 },
    { key: "maxHz", label: "频率上限 Hz（0=奈奎斯特）", type: "number", default: 0 },
    { key: "resize", label: "横向像素倍率", type: "number", default: 2 },
  ],
  runFile: async (bytes, p, ctx) => {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) throw new Error("浏览器不支持 WebAudio");
    const ac = new AC();
    let audio;
    try { audio = await ac.decodeAudioData(bytes.slice().buffer); } catch (e) { throw new Error("解码失败（浏览器只支持 wav/mp3/ogg/m4a）：" + e.message); }
    const win = Number(p.win) || 2048;
    const raw = audio.getChannelData(0);
    const hop = win / 2;
    const frames = Math.max(1, Math.floor((raw.length - win) / hop) + 1);
    const maxHz = Number(p.maxHz) || audio.sampleRate / 2;
    const bins = Math.min(win / 2, Math.floor(maxHz / (audio.sampleRate / win)));
    const cv = document.createElement("canvas");
    cv.width = Math.max(1, frames);
    cv.height = Math.max(1, bins);
    const ctx2 = cv.getContext("2d");
    const img = ctx2.createImageData(cv.width, cv.height);
    const re = new Float32Array(win), im = new Float32Array(win);
    const gain = Number(p.gain) || 40;
    for (let f = 0; f < frames; f++) {
      for (let i = 0; i < win; i++) {
        const s = raw[f * hop + i] || 0;
        re[i] = s * (0.5 - 0.5 * Math.cos(2 * Math.PI * i / (win - 1))); // Hann
        im[i] = 0;
      }
      fft(re, im);
      for (let b = 0; b < bins; b++) {
        const mag = Math.sqrt(re[b] * re[b] + im[b] * im[b]) / win;
        let db = 20 * Math.log10(mag + 1e-12);
        let v = Math.max(0, Math.min(1, (db + gain) / gain));
        const y = bins - 1 - b;
        const idx = (y * cv.width + f) * 4;
        // 伪彩：低=黑蓝，高=黄白
        img.data[idx] = Math.min(255, v * 3 * 255);
        img.data[idx + 1] = Math.min(255, Math.max(0, (v - 0.33) * 3 * 255));
        img.data[idx + 2] = Math.min(255, Math.max(0, (0.33 - v) * 3 * 255));
        img.data[idx + 3] = 255;
      }
    }
    ctx2.putImageData(img, 0, 0);
    const scale = Math.max(1, Number(p.resize) || 1);
    let outCv = cv;
    if (scale > 1) {
      outCv = document.createElement("canvas");
      outCv.width = cv.width * scale;
      outCv.height = cv.height;
      const c2 = outCv.getContext("2d");
      c2.imageSmoothingEnabled = false;
      c2.drawImage(cv, 0, 0, outCv.width, outCv.height);
    }
    const blob = await new Promise((r) => outCv.toBlob(r, "image/png"));
    const png = new Uint8Array(await blob.arrayBuffer());
    return {
      text: `音频 ${audio.duration.toFixed(2)}s　采样率 ${audio.sampleRate}　声道 ${audio.numberOfChannels}\nFFT ${win}，帧 ${frames}，频率上限 ${maxHz} Hz\n输出 ${outCv.width}×${outCv.height} 频谱（横向=时间，纵向=频率，越亮能量越强）`,
      files: [{ name: "spectrogram.png", mime: "image/png", bytes: png }],
    };
  },
});

/* ---------------- MP3 ---------------- */
const BITRATES = {
  "1-1": [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448],
  "1-2": [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
  "1-3": [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
  "2-1": [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256],
  "2-2": [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
  "2-3": [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
};
const RATES = { 1: [44100, 48000, 32000], 2: [22050, 24000, 16000], 25: [11025, 12000, 8000] };

function parseId3(bytes) {
  if (bytesStr(bytes.subarray(0, 3)) !== "ID3") return null;
  const ver = bytes[3], size = ((bytes[6] & 0x7f) << 21) | ((bytes[7] & 0x7f) << 14) | ((bytes[8] & 0x7f) << 7) | (bytes[9] & 0x7f);
  const tags = [];
  const body = bytes.subarray(10, 10 + size);
  let p = 0;
  while (p + 10 < body.length) {
    const id = bytesStr(body.subarray(p, p + 4));
    if (!/^[A-Z0-9]{4}$/.test(id)) break;
    const fsz = ((body[p + 4] & 0x7f) << 21) | ((body[p + 5] & 0x7f) << 14) | ((body[p + 6] & 0x7f) << 7) | (body[p + 7] & 0x7f);
    const data = body.subarray(p + 10, p + 10 + fsz);
    if (fsz > 0 && data.length) {
      const enc = data[0];
      let s = "";
      try {
        if (enc === 0) s = bytesStr(data.subarray(1)).replace(/\0+$/, "");
        else if (enc === 1 || enc === 2) s = new TextDecoder("utf-16").decode(data.subarray(1)).replace(/\0+$/, "");
        else s = new TextDecoder("utf-8").decode(data.subarray(1)).replace(/\0+$/, "");
      } catch {}
      tags.push(`${id}${id === "TXXX" ? "" : ""} = ${s.replace(/[^\S ]+/g, " ").slice(0, 200)}`);
    }
    p += 10 + fsz;
  }
  return { ver, size, tags };
}

register({
  id: "mp3-info",
  cat: "audio",
  name: "MP3 帧 / ID3",
  desc: "扫 MPEG 帧头统计比特率/采样率/帧数、ID3v2 全部文本标签，定位最后一帧后的附加数据（MP3Stego 检测）。",
  tags: ["forensic"],
  kind: "file",
  runFile: async (bytes, p, ctx) => {
    const id3 = parseId3(bytes);
    let off = id3 ? 10 + id3.size : 0;
    let frames = 0, lastEnd = off, brSum = 0;
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let i = off;
    while (i + 4 < bytes.length) {
      if (bytes[i] === 0xff && (bytes[i + 1] & 0xe0) === 0xe0) {
        const verBits = (bytes[i + 1] >> 3) & 3;
        const layerBits = (bytes[i + 1] >> 1) & 3;
        const ver = verBits === 3 ? 1 : verBits === 2 ? 2 : 2.5;
        const layer = 4 - layerBits;
        const bri = (bytes[i + 2] >> 4) & 0xf;
        const sri = (bytes[i + 2] >> 2) & 3;
        const pad = (bytes[i + 2] >> 1) & 1;
        const key = `${ver === 1 ? 1 : ver === 2 ? 2 : 2}-${layer}`;
        const br = (BITRATES[key] || [])[bri] || 0;
        const rate = (RATES[ver === 2.5 ? 25 : ver] || [])[sri] || 0;
        if (br && rate) {
          const len = layer === 1 ? Math.floor(12 * br * 1000 / rate + pad) * 4 : Math.floor((layer === 3 && ver !== 1 ? 72 : 144) * br * 1000 / rate + pad);
          frames++;
          brSum += br;
          lastEnd = i + len;
          i += len;
          continue;
        }
      }
      i++;
    }
    const trailing = bytes.length - lastEnd;
    const dur = frames ? (lastEnd - off) * 8 / ((brSum / frames) * 1000) : 0;
    return {
      text: [
        `MP3 ${ctx.name || ""}  ${fmtSize(bytes.length)}`,
        id3 ? `ID3v2.${id3.ver}（${fmtSize(id3.size)}）标签：\n  ` + (id3.tags.join("\n  ") || "（无可读标签）") : "无 ID3v2 标签",
        "",
        `MPEG 帧 ${frames}，首帧起 0x${(id3 ? 10 + id3.size : 0).toString(16)}，估算时长 ${dur.toFixed(1)}s，平均比特率 ${frames ? (brSum / frames).toFixed(0) : 0} kbps`,
        trailing > 0 ? `⚠ 最后一帧（0x${lastEnd.toString(16)}）之后还有 ${trailing} 字节 → 可能 MP3Stego / 附加数据：\n${hexOf(bytes.subarray(lastEnd, lastEnd + 64))}` : "最后一帧与文件末尾对齐，无附加数据",
        "",
        "MP3Stego：直接点「MP3Stego 提取（自动口令）」即可内置解码（无需外部 Decode.exe）；也可手动 decode -X -P <口令> s.mp3。",
      ].join("\n"),
    };
  },
});

register({
  id: "audio-guide",
  cat: "audio",
  name: "音频隐写路线图",
  desc: "按题目线索选工具：频谱/波形/LSB/MP3Stego/DeepSound/DTMF/摩斯，附命令与判据。",
  kind: "guide",
  run: () => [
    "音频隐写排查顺序（从便宜到贵）：",
    "",
    "1) 看结构：本工具「WAV 结构解析」/「MP3 帧 / ID3」",
    "   · data 后有附加字节 → 直接 carve（可能藏 zip/png）",
    "   · ID3 注释里有没有 base64/口令提示",
    "",
    "2) 看频谱：「音频频谱图」（FFT 2048，增益 40）",
    "   · 频谱里出现字母/二维码/波形图 → 抄下来就是答案（Audacity 同款原理）",
    "   · 高频段一整条亮线 → 可能 SSTV（用 qsstv 解）",
    "",
    "3) 看波形：「音频 LSB 提取」bit0，左右声道分别试",
    "   · 出现 PK/PNG 文件头 → 保存为二进制文件",
    "",
    "4) 听内容：摩斯/DTMF/倒放/变速",
    "   · DTMF 用 multimon-ng -a DTMF；摩斯用本工具「摩斯电码」贴听写结果",
    "",
    "5) 专用工具：",
    "   · MP3Stego: 本工具「MP3Stego 提取（自动口令）」（内置，无需 Decode.exe）；或 decode -X -P pass s.mp3",
    "   · DeepSound: Windows GUI，选文件 + 口令后 Extract",
    "   · steghide（wav）: 本工具「steghide 提取」",
    "   · silenteye / wavsteg / stegolsb",
    "",
    "判据速记：波形几乎水平但有细密抖动 → LSB；频谱有规整文字 → 频谱隐写；文件尾部多出字节 → 拼接型。",
  ].join("\n"),
});
