/*
 * extras.js — 补充操作：Data URI、PNG 尾部剥离、GIF 帧差、文件拼接（造题/复现）。
 */
import {
  strBytes, bytesStr, hexOf, fmtSize, crc32, concatBytes, bytePreview,
} from "./util.js";
import { register } from "./registry.js";
import { parsePng, parseGif } from "./imagefmt.js";

/* ---------------- Data URI ---------------- */
register({
  id: "data-uri",
  cat: "text",
  name: "Data URI 解析 / 生成",
  desc: "把 data:image/png;base64,… 拆成 MIME + 原始字节（可下载），也能反向把文本包成 Data URI。",
  params: [{ key: "mime", label: "生成时的 MIME", type: "text", default: "text/plain" }],
  run(t, p) {
    const s = t.trim();
    if (/^data:/.test(s)) {
      const m = s.match(/^data:([^;,]*)(;[^,]*)?,(.*)$/s);
      if (!m) throw new Error("Data URI 格式不完整");
      const mime = m[1] || "text/plain";
      const isB64 = /;base64/i.test(m[2] || "");
      const body = m[3];
      let bytes;
      if (isB64) {
        const bin = atob(body.replace(/\s/g, ""));
        bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      } else {
        bytes = strBytes(decodeURIComponent(body));
      }
      return {
        text: `MIME ${mime}${isB64 ? "（base64）" : "（百分号编码）"}　${fmtSize(bytes.length)}\n\n` + bytePreview(bytes, 1500),
        files: [{ name: "data_uri_out.bin", mime, bytes }],
      };
    }
    const mime = p.mime || "text/plain";
    const b64 = btoa(String.fromCharCode(...strBytes(s).subarray(0, 100000)));
    return `data:${mime};base64,${b64}`;
  },
  detect(t) { return /^data:[a-z0-9.+-]+\/[a-z0-9.+-]+/i.test(t.trim()) ? 0.8 : 0; },
});

/* ---------------- PNG 尾部剥离 ---------------- */
register({
  id: "png-strip",
  cat: "filefmt",
  name: "PNG 尾部数据剥离",
  desc: "把 IEND 之后的附加数据切掉（或反向单独导出那段数据），得到干净图片 / 纯 payload。",
  tags: ["hot"],
  kind: "file",
  params: [{ key: "mode", label: "输出", type: "select", default: "clean", options: [
    { value: "clean", label: "干净 PNG（切掉尾部）" }, { value: "payload", label: "只导出尾部数据" },
  ] }],
  runFile: async (bytes, p) => {
    const { endOffset, trailing } = parsePng(bytes);
    if (!trailing) return { text: "该 PNG 的 IEND 之后没有附加数据。" };
    if (p.mode === "payload") {
      const payload = bytes.subarray(endOffset);
      return { text: `尾部 ${fmtSize(trailing)}\n\n` + bytePreview(payload, 1200), files: [{ name: "payload.bin", mime: "application/octet-stream", bytes: payload }] };
    }
    const clean = bytes.subarray(0, endOffset);
    return { text: `已切掉 ${fmtSize(trailing)}，输出 ${fmtSize(clean.length)} 的干净 PNG。`, files: [{ name: "clean.png", mime: "image/png", bytes: clean }] };
  },
});

/* ---------------- GIF 帧差 ---------------- */
register({
  id: "gif-diff",
  cat: "video",
  name: "GIF 帧差图",
  desc: "相邻帧逐像素求差并放大，专门找「只在某个瞬间出现、肉眼跟着看不出」的文字或图案。",
  kind: "file",
  params: [{ key: "gain", label: "差值放大", type: "number", default: 12 }],
  runFile: async (bytes, p) => {
    const parsed = parseGif(bytes);
    const { w, h, gct, frames } = parsed;
    if (frames.length < 2) return { text: `只有 ${frames.length} 帧，无法做帧差。` };
    const pal = gct || frames[0].lct;
    const toRGBA = (f) => {
      const arr = new Uint8ClampedArray(w * h * 4);
      for (let y = 0; y < f.fh; y++) for (let x = 0; x < f.fw; x++) {
        const idx = f.indices[y * f.fw + x];
        const px = ((f.fy + y) * w + (f.fx + x)) * 4;
        arr[px] = pal[idx * 3]; arr[px + 1] = pal[idx * 3 + 1]; arr[px + 2] = pal[idx * 3 + 2]; arr[px + 3] = 255;
      }
      return arr;
    };
    const gain = Number(p.gain) || 12;
    const files = [];
    let prev = toRGBA(frames[0]);
    for (let i = 1; i < Math.min(frames.length, 40); i++) {
      const cur = toRGBA(frames[i]);
      const out = new ImageData(w, h);
      for (let k = 0; k < cur.length; k += 4) {
        for (let c = 0; c < 3; c++) out.data[k + c] = Math.min(255, Math.abs(cur[k + c] - prev[k + c]) * gain);
        out.data[k + 3] = 255;
      }
      const cv = document.createElement("canvas");
      cv.width = w; cv.height = h;
      cv.getContext("2d").putImageData(out, 0, 0);
      const blob = await new Promise((r) => cv.toBlob(r, "image/png"));
      files.push({ name: `diff_${i}_${i + 1}.png`, mime: "image/png", bytes: new Uint8Array(await blob.arrayBuffer()) });
      prev = cur;
    }
    return { text: `共 ${frames.length} 帧，导出 ${files.length} 张相邻帧差图（放大 ${gain}×）。`, files };
  },
});

/* ---------------- 文件拼接 ---------------- */
register({
  id: "file-append",
  cat: "filefmt",
  name: "文件拼接（造题/复现）",
  desc: "把文本或文件追加到载体尾部（PNG/ZIP/JPEG 都能拼），用于复现「附加数据」题或做自测样本。",
  kind: "file",
  params: [{ key: "payload", label: "追加的文本", type: "text", default: "flag{appended}" }],
  runFile: async (bytes, p) => {
    const payload = strBytes(p.payload || "");
    const out = concatBytes(bytes, payload);
    return {
      text: `原 ${fmtSize(bytes.length)} + 追加 ${fmtSize(payload.length)} = ${fmtSize(out.length)}\n追加后可用「内嵌文件雕刻」「文件类型识别」验证尾部检测。`,
      files: [{ name: "appended.bin", mime: "application/octet-stream", bytes: out }],
    };
  },
});
