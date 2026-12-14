/*
 * run.js — 统一调用入口：补默认参数、统一返回值形状、错误包装。
 * 返回值：{ text, html?, files?: [{name,mime,bytes?,dataUrl?}], ms }
 */
import { strBytes } from "./util.js";

export function defaultParams(op) {
  const p = {};
  for (const d of op.params || []) {
    p[d.key] = d.type === "bool" ? !!d.default : d.type === "number" ? (d.default === "" || d.default === undefined ? "" : Number(d.default)) : (d.default ?? "");
  }
  return p;
}

export function mergeParams(op, given) {
  const base = defaultParams(op);
  if (given) for (const k of Object.keys(given)) if (given[k] !== undefined && given[k] !== null) base[k] = given[k];
  return base;
}

export function normalizeResult(res, elapsed) {
  if (res === undefined || res === null) return { text: "", ms: elapsed };
  if (typeof res === "string") return { text: res, ms: elapsed };
  const out = {
    text: res.text || "",
    html: res.html || "",
    files: res.files || [],
    meta: res.meta || null,
    ms: elapsed,
  };
  return out;
}

export async function runOp(op, direction, input, params, ctx) {
  const p = mergeParams(op, params);
  const t0 = performance.now();
  let fn = null;
  if (direction === "file") fn = op.runFile;
  else if (direction === "encode") fn = op.encode || op.run;
  else if (direction === "decode") fn = op.decode || op.run;
  else fn = op.run || op.encode;
  if (!fn) throw new Error("该操作不支持此方向：" + direction);
  const res = await fn.call(op, input, p, ctx || {});
  return normalizeResult(res, performance.now() - t0);
}

/* 供文件类操作使用：把 bytes 包成 {bytes,name,type} 传入 */
export function fileCtx(file) {
  return { name: file.name || "", size: file.size || 0, type: file.type || "" };
}

export async function readFileBytes(file) {
  const buf = await file.arrayBuffer();
  return new Uint8Array(buf);
}

export function textToBytesSafe(t) { return strBytes(t); }
