#!/usr/bin/env node
/*
 * serve.mjs — 零依赖 Node 静态服务器（杂货铺 · EBMisc 的备用启动方式，作者：圆肖）
 *
 * 存在的理由：机器上没有 Python 时也能离线跑起来，不联网、不装包、不下载任何东西。
 *   · 正确下发 application/wasm，否则 steghide / zxing 的 WebAssembly 会被浏览器拒绝
 *   · 补 COOP / COEP，让需要 SharedArrayBuffer 的能力可用
 *   · 提供 /api/health，环境面板据此判定「本机服务在位」
 *
 * 用法：
 *   node serve.mjs            # 默认端口 8180
 *   node serve.mjs 9000       # 指定端口
 *   node serve.mjs 9000 --no-open
 *
 * 说明：7-Zip 解包等「本机工具」能力依赖 Python 版的 Start.py；
 *      用本脚本启动时，这些能力在环境面板里会显示为未连接，其余功能不受影响。
 */
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { exec } from "node:child_process";

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const PORT = Number(argv.find((a) => /^\d+$/.test(a)) || process.env.PORT || 8180);
const OPEN = !argv.includes("--no-open");
const HOST = "127.0.0.1";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".htm": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".bmp": "image/bmp",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".ttf": "font/ttf",
  ".otf": "font/otf",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/plain; charset=utf-8",
  ".csv": "text/csv; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".pdf": "application/pdf",
  ".zip": "application/zip",
  ".7z": "application/x-7z-compressed",
  ".rar": "application/vnd.rar",
  ".wav": "audio/wav",
  ".mp3": "audio/mpeg",
  ".ogg": "audio/ogg",
  ".flac": "audio/flac",
  ".mp4": "video/mp4",
  ".webm": "video/webm",
};

function mimeOf(p) {
  return MIME[path.extname(p).toLowerCase()] || "application/octet-stream";
}

/** 阻断目录穿越：解析后必须仍在 ROOT 之内 */
function resolveSafe(urlPath) {
  let rel = decodeURIComponent(urlPath.split("?")[0].split("#")[0]);
  if (rel.endsWith("/")) rel += "index.html";
  const abs = path.resolve(ROOT, "." + path.posix.normalize(rel));
  if (abs !== ROOT && !abs.startsWith(ROOT + path.sep)) return null;
  return abs;
}

function send(res, code, body, type = "text/plain; charset=utf-8", extra = {}) {
  res.writeHead(code, {
    "Content-Type": type,
    "Content-Length": Buffer.byteLength(body),
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "cross-origin",
    "Cache-Control": "no-store",
    ...extra,
  });
  res.end(body);
}

function sendJson(res, obj, code = 200) {
  send(res, code, JSON.stringify(obj), "application/json; charset=utf-8");
}

const server = http.createServer((req, res) => {
  const url = req.url || "/";

  if (req.method === "GET" && (url === "/api/health" || url.startsWith("/api/health?"))) {
    return sendJson(res, { ok: true, app: "EBMisc", author: "圆肖", port: PORT, runtime: "node" });
  }

  // 环境面板在 Node 模式下按「服务端未提供工具探测」降级，这里明确回 501
  if (url.startsWith("/api/")) {
    return sendJson(res, { ok: false, error: "该能力需要 Python 版 Start.py", runtime: "node" }, 501);
  }

  if (req.method !== "GET" && req.method !== "HEAD") {
    return send(res, 405, "Method Not Allowed");
  }

  let target = resolveSafe(url);
  if (!target) return send(res, 403, "Forbidden");

  fs.stat(target, (err, st) => {
    if (!err && st.isDirectory()) {
      target = path.join(target, "index.html");
      return serveFile(target, res, req);
    }
    if (err) return send(res, 404, "Not Found");
    serveFile(target, res, req);
  });
});

function serveFile(file, res, req) {
  fs.readFile(file, (err, buf) => {
    if (err) return send(res, 404, "Not Found");
    const head = {
      "Content-Type": mimeOf(file),
      "Content-Length": buf.length,
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cross-Origin-Embedder-Policy": "require-corp",
      "Cross-Origin-Resource-Policy": "cross-origin",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    };
    res.writeHead(200, head);
    res.end(req.method === "HEAD" ? undefined : buf);
  });
}

server.on("error", (e) => {
  if (e.code === "EADDRINUSE") {
    console.error(`端口 ${PORT} 已被占用，换一个：node serve.mjs ${PORT + 1}`);
  } else {
    console.error("启动失败：", e.message);
  }
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  const url = `http://${HOST}:${PORT}/`;
  console.log(`杂货铺 · EBMisc 已启动（Node 静态服务）：${url}`);
  console.log("按 Ctrl+C 停止。");
  if (OPEN) {
    const cmd = process.platform === "win32" ? `start "" "${url}"`
      : process.platform === "darwin" ? `open "${url}"` : `xdg-open "${url}"`;
    exec(cmd, () => {});
  }
});
