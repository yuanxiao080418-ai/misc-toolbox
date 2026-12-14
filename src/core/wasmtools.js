/*
 * wasmtools.js — WASM 工具接入：steghide（嵌入/提取，支持口令字典）。
 * 资源：public/wasm/steghide/*（上游 steghide 0.5.1，COPYING.txt 随附）。
 */
import { bytesStr, hexOf, printableRatio, fmtSize, bytePreview } from "./util.js";
import { register } from "./registry.js";

function workerUrl() {
  return new URL("public/wasm/steghide/steghide.worker.js", document.baseURI).href;
}

function extOf(name, type) {
  const n = (name || "").toLowerCase();
  if (n.endsWith(".jpg") || n.endsWith(".jpeg")) return "jpg";
  if (n.endsWith(".wav")) return "wav";
  if (n.endsWith(".bmp")) return "bmp";
  if (n.endsWith(".au")) return "au";
  return type && type.includes("wav") ? "wav" : "jpg";
}

/* 单 worker 内顺序跑多个口令（worker 每次作业自建模块，互不污染） */
function runSteghide(carrier, ext, keys) {
  return new Promise((resolve, reject) => {
    let w;
    try { w = new Worker(workerUrl(), { type: "module" }); }
    catch (e) { reject(new Error("Worker 启动失败（需通过 http 服务器打开页面）：" + e.message)); return; }
    const results = [];
    let idx = 0;
    const send = () => {
      if (idx >= keys.length) { w.terminate(); resolve(results); return; }
      w.postMessage({ id: idx, op: "extract", carrier, ext, key: keys[idx] });
    };
    w.onmessage = (ev) => {
      const r = ev.data;
      results.push({ key: keys[idx], ...r });
      idx++;
      send();
    };
    w.onerror = (e) => { try { w.terminate(); } catch {} reject(new Error("steghide worker 错误：" + (e.message || "未知"))); };
    send();
  });
}

register({
  id: "steghide",
  cat: "imgstego",
  name: "steghide 提取（JPEG/WAV/BMP）",
  desc: "内置 steghide 0.5.1 WASM：给定口令或字典直接提取嵌入文件。空口令先试一轮，再依次试字典。",
  tags: ["hot", "stego"],
  kind: "file",
  params: [
    { key: "key", label: "口令（可留空）", type: "text", default: "" },
    { key: "dict", label: "字典（每行一个，可选）", type: "textarea", default: "" },
    { key: "max", label: "最多尝试口令数", type: "number", default: 12 },
  ],
  runFile: async (bytes, p, ctx) => {
    const ext = extOf(ctx.name, ctx.type);
    const keys = [];
    keys.push(p.key || "");
    if (p.dict) keys.push(...p.dict.split(/\r?\n/).map((s) => s.trim()).filter(Boolean));
    const builtin = ["", "123456", "password", "flag", "admin", "steghide", "ctf", "1234"];
    for (const b of builtin) if (!keys.includes(b)) keys.push(b);
    const use = [...new Set(keys)].slice(0, Number(p.max) || 12);
    const results = await runSteghide(bytes, ext, use);
    const hit = results.find((r) => r.ok);
    const tried = results.map((r) => `  ${JSON.stringify(r.key)} → ${r.ok ? "✓ 命中 " + fmtSize(r.outBytes || 0) : "✗ " + (r.rc === undefined ? "err" : "rc=" + r.rc)}`).join("\n");
    if (!hit) {
      return { text: `steghide（${ext}）尝试 ${use.length} 个口令均失败：\n\n${tried}\n\n建议：\n· 口令常在题目描述/文件名/EXIF 里（先看「JPEG 结构与 EXIF」）\n· 换更大字典（stegseek 比 steghide 快百倍：stegseek x.jpg rockyou.txt）\n· 若提示 "could not extract any data with that passphrase"，说明载体没有 steghide 数据` };
    }
    const data = hit.bytes instanceof Uint8Array ? hit.bytes : new Uint8Array(hit.bytes);
    return {
      text: `✓ 口令命中：${JSON.stringify(hit.key)}　解出 ${fmtSize(data.length)}\n\n` +
        bytePreview(data, 4000) +
        `\n\n尝试记录：\n${tried}`,
      files: [{ name: "steghide_out.bin", mime: "application/octet-stream", bytes: data }],
    };
  },
});

register({
  id: "steghide-embed",
  cat: "imgstego",
  name: "steghide 嵌入（造题/验证）",
  desc: "把文本嵌进 JPEG/WAV 载体并输出新文件，用于自测提取流程或复现题目。",
  kind: "file",
  params: [
    { key: "key", label: "口令（可空）", type: "text", default: "" },
    { key: "payload", label: "要嵌入的文本", type: "text", default: "flag{test}" },
  ],
  runFile: async (bytes, p, ctx) => {
    const ext = extOf(ctx.name, ctx.type);
    const url = workerUrl();
    const payload = new TextEncoder().encode(p.payload || "flag{test}");
    const res = await new Promise((resolve, reject) => {
      const w = new Worker(url, { type: "module" });
      w.onmessage = (ev) => { w.terminate(); resolve(ev.data); };
      w.onerror = (e) => { w.terminate(); reject(new Error(e.message)); };
      w.postMessage({ id: 0, op: "embed", carrier: bytes, ext, key: p.key || "", payload });
    });
    if (!res.ok || !res.bytes) return { text: "嵌入失败：\n" + (res.log || []).join("\n") };
    const out = res.bytes instanceof Uint8Array ? res.bytes : new Uint8Array(res.bytes);
    return { text: `已嵌入 ${fmtSize(payload.length)}，输出 ${fmtSize(out.length)}（口令 ${JSON.stringify(p.key || "")}）`, files: [{ name: `stego.${ext}`, mime: ext === "wav" ? "audio/wav" : "image/jpeg", bytes: out }] };
  },
});
