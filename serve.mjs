#!/usr/bin/env node
/*
 * serve.mjs — 零依赖 Node 静态服务器（杂货铺 · EBMisc 的备用启动方式，作者：圆肖）
 *
 * 存在的理由：机器上没有 Python 时也能离线跑起来，不联网、不装包、不下载任何东西。
 *   · 正确下发 application/wasm，否则 steghide / zxing 的 WebAssembly 会被浏览器拒绝
 *   · 补 COOP / COEP，让需要 SharedArrayBuffer 的能力可用
 *   · 提供 /api/health，环境面板据此判定「本机服务在位」
 *   · 提供 POST /api/ai/chat：把 AI 解题助手的模型请求转发给用户填写的
 *     OpenAI 兼容接口并原样流式回传（SSE），只在本机回环监听，不保存 Key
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

const LOCAL_TOOLS_PATH = path.join(ROOT, "data", "localtools.json");
const CONF_PATH = path.join(ROOT, "tools.conf.json");
// 外观偏好（界面风格 / 昼夜 / 主题配色 / 动效）：落盘到 ui.conf.json，换浏览器或换端口也能恢复
const PREFS_PATH = path.join(ROOT, "ui.conf.json");
const PREF_STYLES = ["ir", "soc", "kali", "analyst"];
const PREF_THEMES = ["system", "light", "dark"];
function sanitizePrefs(raw) {
  const out = {};
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
  if (PREF_STYLES.includes(raw.style)) out.style = raw.style;
  if (PREF_THEMES.includes(raw.theme)) out.theme = raw.theme;
  if (typeof raw.accent === "string") {
    const a = raw.accent.trim().toLowerCase();
    if (a === "") out.accent = "";
    else if (/^#[0-9a-f]{6}$/.test(a)) out.accent = a;
  }
  if (raw.motion === "0" || raw.motion === "1" || raw.motion === true || raw.motion === false) {
    out.motion = raw.motion === true || raw.motion === "1" ? "1" : "0";
  }
  return out;
}
function loadPrefs() {
  try {
    const p = JSON.parse(fs.readFileSync(PREFS_PATH, "utf8"));
    return sanitizePrefs(p);
  } catch { return {}; }
}
function savePrefs(prefs) {
  try {
    const tmp = PREFS_PATH + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify(prefs, null, 2) + "\n", "utf8");
    fs.renameSync(tmp, PREFS_PATH);
    return true;
  } catch { return false; }
}
function loadPrefsSavedAt() {
  try {
    const p = JSON.parse(fs.readFileSync(PREFS_PATH, "utf8"));
    return p && typeof p.savedAt === "string" ? p.savedAt : "";
  } catch { return ""; }
}
function prefsPayload(extra = {}) {
  const out = { ok: true, runtime: "node", file: "ui.conf.json", prefs: loadPrefs(), ...extra };
  if (!out.savedAt) {
    const at = loadPrefsSavedAt();
    if (at) out.savedAt = at;
  }
  return out;
}

/** 读取 data/localtools.json（本地工具目录：探测路径 + 用途 + 快捷说明 + 核心 op 映射） */
function loadLocalCatalog() {
  try {
    const c = JSON.parse(fs.readFileSync(LOCAL_TOOLS_PATH, "utf8"));
    return c && Array.isArray(c.tools) ? c : { toolRoot: "", tools: [] };
  } catch { return { toolRoot: "", tools: [] }; }
}
function loadConf() {
  try {
    const c = JSON.parse(fs.readFileSync(CONF_PATH, "utf8"));
    return c && typeof c === "object" && !Array.isArray(c) ? c : {};
  } catch { return {}; }
}
function saveConf(conf) {
  try {
    fs.writeFileSync(CONF_PATH, JSON.stringify(conf, null, 2) + "\n", "utf8");
    return true;
  } catch { return false; }
}
/** 展开 %ProgramFiles% / %APP% / %MISC_ROOT% 等变量；有未解析变量返回空串（视为无效路径） */
function expandLocalPath(raw, catalog) {
  let s = String(raw || "").trim().replace(/^["']+|["']+$/g, "");
  if (!s) return "";
  s = s.replace(/%APP%/gi, ROOT).replace(/%MISC_ROOT%/gi, catalog.toolRoot || "");
  s = s.replace(/%([^%]+)%/g, (_, k) => {
    const v = process.env[k] ?? process.env[k.toUpperCase()] ?? process.env[k.toLowerCase()] ?? "";
    return v;
  });
  if (/%[^%]+%/.test(s)) return "";
  return s;
}
function findInPath(bin) {
  const dirs = String(process.env.PATH || "").split(path.delimiter).filter(Boolean);
  for (const raw of dirs) {
    const d = raw.replace(/^"|"$/g, "");
    const p = path.join(d, bin);
    try { if (fs.statSync(p).isFile()) return p; } catch { /* 继续 */ }
  }
  return "";
}
/** 按「手动连接 → 随包内置 → 工具目录 → 安装位置 → PATH」顺序找一个本地工具 */
function locateLocalTool(t, catalog, conf) {
  const list = [];
  const saved = conf.localtools && conf.localtools[t.id];
  if (saved) list.push([expandLocalPath(saved, catalog), "手动连接"]);
  for (const rel of t.bundled || []) list.push([path.join(ROOT, rel), "随包内置"]);
  for (const rel of t.portable || []) {
    if (catalog.toolRoot) list.push([path.join(catalog.toolRoot, ...String(rel).split("/")), "工具目录"]);
  }
  for (const raw of t.paths || []) list.push([expandLocalPath(raw, catalog), "安装位置"]);
  for (const bin of t.bins || []) {
    const hit = findInPath(bin);
    if (hit) list.push([hit, "PATH"]);
  }
  for (const [p, source] of list) {
    if (!p) continue;
    try {
      if (fs.statSync(p).isFile()) return { ok: true, path: path.normalize(p), source };
    } catch { /* 不存在 */ }
  }
  return { ok: false, path: "", source: "" };
}
function localToolsPayload() {
  const catalog = loadLocalCatalog();
  const conf = loadConf();
  const tools = catalog.tools.map((t) => {
    const r = locateLocalTool(t, catalog, conf);
    return { id: t.id, name: t.name, ok: r.ok, path: r.path, source: r.source };
  });
  return {
    ok: true, backend: "node", platform: process.platform, toolRoot: catalog.toolRoot || "",
    total: tools.length, connected: tools.filter((x) => x.ok).length, tools,
  };
}
function readJsonBody(req, res, limit, cb) {
  const chunks = [];
  let size = 0, tooBig = false;
  req.on("data", (c) => {
    size += c.length;
    if (size > limit) { tooBig = true; return; }
    chunks.push(c);
  });
  req.on("error", () => { try { res.destroy(); } catch { /* ignore */ } });
  req.on("end", () => {
    if (tooBig) return sendJson(res, { ok: false, error: "请求体过大" }, 413);
    try { cb(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}")); }
    catch { return sendJson(res, { ok: false, error: "请求体不是合法 JSON" }, 400); }
  });
}
function handleLocalToolsSet(req, res) {
  readJsonBody(req, res, 64 * 1024, (data) => {
    const catalog = loadLocalCatalog();
    const t = catalog.tools.find((x) => x.id === data.id);
    if (!t) return sendJson(res, { ok: false, error: "不在本地工具目录中：" + String(data.id || "") }, 400);
    let p = expandLocalPath(data.path, catalog);
    if (!p) return sendJson(res, { ok: false, error: "路径为空或包含未解析的环境变量" }, 400);
    try {
      const st = fs.statSync(p);
      if (st.isDirectory()) {
        const bins = t.bins && t.bins.length ? t.bins : [t.bins && t.bins[0]].filter(Boolean);
        let found = "";
        for (const b of bins) { const c = path.join(p, b); try { if (fs.statSync(c).isFile()) { found = c; break; } } catch { /* 继续 */ } }
        if (!found) {
          for (const sub of fs.readdirSync(p, { withFileTypes: true })) {
            if (!sub.isDirectory()) continue;
            for (const b of bins) { const c = path.join(p, sub.name, b); try { if (fs.statSync(c).isFile()) { found = c; break; } } catch { /* 继续 */ } }
            if (found) break;
          }
        }
        if (!found) return sendJson(res, { ok: false, error: `该目录下没找到 ${t.name} 的可执行文件（${bins.join(" / ") || "未配置"}）` }, 400);
        p = found;
      } else if (!st.isFile()) {
        return sendJson(res, { ok: false, error: "路径不是文件：" + p }, 400);
      }
    } catch { return sendJson(res, { ok: false, error: "路径不存在：" + p }, 400); }
    const conf = loadConf();
    conf.localtools = { ...(conf.localtools || {}), [t.id]: path.normalize(p) };
    if (!saveConf(conf)) return sendJson(res, { ok: false, error: "写入 tools.conf.json 失败（请检查目录写权限）" }, 500);
    return sendJson(res, { ok: true, saved: path.normalize(p), ...localToolsPayload() });
  });
}
function handleLocalToolsReset(req, res) {
  readJsonBody(req, res, 64 * 1024, (data) => {
    const conf = loadConf();
    if (conf.localtools && conf.localtools[data.id]) {
      delete conf.localtools[data.id];
      saveConf(conf);
    }
    return sendJson(res, { ok: true, ...localToolsPayload() });
  });
}

/* ================= MCP 客户端（AI 设置 → MCP：Streamable HTTP / stdio） =================
 * 只在本机回环服务里执行，供前端 /api/mcp/tools（列出工具）与 /api/mcp/call（调用工具）使用。
 * 服务器配置由浏览器在每次请求里带上，服务端不落盘、不记忆。
 */
const MCP_PROTOCOL = "2025-03-26";
const MCP_TIMEOUT_MS = 30000;
const MCP_CALL_TIMEOUT_MS = 60000;

function mcpClip(s, n) {
  const t = String(s == null ? "" : s).replace(/\s+/g, " ").trim();
  return t.length > n ? t.slice(0, n - 1) + "…" : t;
}
function mcpErrText(e) {
  if (!e) return "未知错误";
  return typeof e === "string" ? e : (e.message || String(e));
}
function mcpNormServer(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("缺少 MCP 服务器配置");
  const transport = raw.transport === "stdio" ? "stdio" : "http";
  const cleanMap = (h) => {
    const out = {};
    if (h && typeof h === "object" && !Array.isArray(h)) {
      for (const [k, v] of Object.entries(h)) {
        if (String(k).trim()) out[String(k).trim()] = v == null ? "" : String(v);
      }
    }
    return out;
  };
  if (transport === "http") {
    const url = String(raw.url || "").trim();
    if (!/^https?:\/\//i.test(url)) throw new Error("MCP 地址需要以 http:// 或 https:// 开头");
    return { transport, url, headers: cleanMap(raw.headers) };
  }
  const command = String(raw.command || "").trim();
  if (!command) throw new Error("stdio 传输需要填写启动命令（如 npx / python）");
  const args = Array.isArray(raw.args) ? raw.args.map((x) => String(x)) : [];
  return { transport, command, args, env: cleanMap(raw.env) };
}
/** 从 JSON 或 SSE 响应文本里取出 JSON-RPC 响应（匹配 id，或首个带 result/error 的对象） */
function mcpParseResponse(text, contentType, expectId) {
  const raw = String(text || "").trim();
  if (!raw) return null;
  const pick = (o) => o && typeof o === "object" && ("result" in o || "error" in o);
  if (String(contentType || "").includes("text/event-stream") || /^(data|event|id):/m.test(raw)) {
    let fallback = null;
    for (const block of raw.split(/\r?\n\r?\n/)) {
      const dataLines = block.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim());
      if (!dataLines.length) continue;
      try {
        const msg = JSON.parse(dataLines.join("\n"));
        if (pick(msg)) {
          if (expectId == null || msg.id === expectId) return msg;
          if (!fallback) fallback = msg;
        }
      } catch { /* 跳过非 JSON 事件 */ }
    }
    return fallback;
  }
  try { return JSON.parse(raw); } catch { throw new Error("MCP 返回的不是合法 JSON：" + mcpClip(raw, 160)); }
}
async function mcpHttpSession(srv, fn) {
  let sid = "";
  const post = async (payload, timeoutMs, optional) => {
    const headers = {
      "Content-Type": "application/json",
      "Accept": "application/json, text/event-stream",
      "User-Agent": "EBMisc-MCP/1.0",
      ...srv.headers,
    };
    if (sid) headers["Mcp-Session-Id"] = sid;
    const ms = timeoutMs || MCP_TIMEOUT_MS;
    let r;
    try {
      r = await fetch(srv.url, { method: "POST", headers, body: JSON.stringify(payload), signal: AbortSignal.timeout(ms) });
    } catch (e) {
      if (e && (e.name === "TimeoutError" || e.name === "AbortError")) throw new Error(`MCP 服务响应超时（>${Math.round(ms / 1000)}s）`);
      const cause = e && e.cause ? (e.cause.code || "") : "";
      throw new Error(`无法连接 MCP 服务：${mcpErrText(e)}${cause ? "（" + cause + "）" : ""}`);
    }
    const newSid = r.headers.get("mcp-session-id");
    if (newSid) sid = newSid;
    const text = await r.text();
    if (!r.ok) {
      if (optional) return null;
      throw new Error(`MCP 服务返回 HTTP ${r.status}${text ? "：" + mcpClip(text, 200) : ""}`);
    }
    const msg = mcpParseResponse(text, r.headers.get("content-type"), payload.id);
    if (payload.id != null && !msg && !optional) throw new Error("MCP 服务没有返回对应响应");
    return msg;
  };
  const init = await post({
    jsonrpc: "2.0", id: 1, method: "initialize",
    params: { protocolVersion: MCP_PROTOCOL, capabilities: {}, clientInfo: { name: "EBMisc-MCP", version: "1.0.0" } },
  }, MCP_TIMEOUT_MS);
  if (init && init.error) throw new Error("MCP 初始化失败：" + (init.error.message || JSON.stringify(init.error)));
  try { await post({ jsonrpc: "2.0", method: "notifications/initialized" }, MCP_TIMEOUT_MS, true); } catch { /* 部分服务不接受该通知，忽略 */ }
  let nextId = 2;
  const rpc = async (method, params, timeoutMs) => {
    const id = nextId++;
    const msg = await post({ jsonrpc: "2.0", id, method, params: params || {} }, timeoutMs || MCP_TIMEOUT_MS);
    if (!msg) throw new Error("MCP 服务没有返回响应");
    if (msg.error) throw new Error(msg.error.message || JSON.stringify(msg.error));
    return msg.result;
  };
  return fn(rpc, init ? init.result : null);
}
async function mcpStdioSession(srv, fn) {
  const { spawn } = await import("node:child_process");
  const useShell = process.platform === "win32";
  const q = (s) => (/[\s"&|<>^()%]/.test(s) ? '"' + String(s).replace(/"/g, '\\"') + '"' : String(s));
  const child = useShell
    ? spawn([srv.command, ...srv.args].map(q).join(" "), [], { shell: true, env: { ...process.env, ...srv.env }, windowsHide: true, stdio: ["pipe", "pipe", "pipe"] })
    : spawn(srv.command, srv.args, { env: { ...process.env, ...srv.env }, windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
  let alive = true, stderrTail = "", spawnErr = "";
  child.stderr.on("data", (d) => { stderrTail = (stderrTail + d.toString("utf8")).slice(-1200); });
  const pending = new Map();
  const failAll = (msg) => { for (const [, p] of pending) p({ error: { message: msg } }); pending.clear(); };
  child.on("error", (e) => { alive = false; spawnErr = mcpErrText(e); failAll("无法启动 MCP 进程：" + spawnErr); });
  child.on("exit", (code, sig) => {
    alive = false;
    if (!spawnErr) failAll(`MCP 进程已退出（code ${code}${sig ? " / " + sig : ""}）${stderrTail ? "：" + mcpClip(stderrTail, 300) : ""}`);
  });
  let buf = "";
  child.stdout.on("data", (d) => {
    buf += d.toString("utf8");
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      if (msg && msg.id != null && pending.has(msg.id)) {
        const p = pending.get(msg.id); pending.delete(msg.id); p(msg);
      }
    }
  });
  const send = (obj) => {
    try { child.stdin.write(JSON.stringify(obj) + "\n"); } catch { /* 进程已退出：由 pending / exit 统一报错 */ }
  };
  let nextId = 1;
  const rpc = (method, params, timeoutMs) => new Promise((resolve, reject) => {
    if (!alive) {
      const why = spawnErr || (stderrTail ? mcpClip(stderrTail, 300) : "进程已退出");
      reject(new Error(`MCP 进程不可用：${why}`));
      return;
    }
    const ms = timeoutMs || MCP_TIMEOUT_MS;
    const id = nextId++;
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`MCP 进程响应超时（>${Math.round(ms / 1000)}s）${stderrTail ? "：" + mcpClip(stderrTail, 240) : ""}`));
    }, ms);
    pending.set(id, (msg) => {
      clearTimeout(timer);
      if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
      else resolve(msg.result);
    });
    send({ jsonrpc: "2.0", id, method, params: params || {} });
  });
  const kill = () => {
    try { child.stdin.end(); } catch { /* ignore */ }
    try {
      if (process.platform === "win32") spawn("taskkill", ["/pid", String(child.pid), "/T", "/F"], { windowsHide: true, stdio: "ignore" }).on("error", () => {});
      else child.kill("SIGKILL");
    } catch { /* ignore */ }
  };
  try {
    const init = await rpc("initialize", { protocolVersion: MCP_PROTOCOL, capabilities: {}, clientInfo: { name: "EBMisc-MCP", version: "1.0.0" } }, 20000);
    send({ jsonrpc: "2.0", method: "notifications/initialized" });
    return await fn(rpc, init);
  } catch (e) {
    const base = mcpErrText(e);
    if (!base.includes("进程输出") && stderrTail && (base.includes("不可用") || base.includes("超时") || base.includes("已退出"))) {
      throw new Error(base + "；进程输出：" + mcpClip(stderrTail, 300));
    }
    throw e;
  } finally {
    kill();
  }
}
async function mcpRun(rawServer, fn) {
  const srv = mcpNormServer(rawServer);
  return srv.transport === "stdio" ? mcpStdioSession(srv, fn) : mcpHttpSession(srv, fn);
}
async function mcpListTools(rawServer) {
  return mcpRun(rawServer, async (rpc, init) => {
    const tools = [];
    let cursor;
    for (let page = 0; page < 10; page++) {
      const res = await rpc("tools/list", cursor ? { cursor } : {});
      for (const t of (res && res.tools) || []) {
        const name = String((t && t.name) || "");
        if (!name) continue;
        tools.push({
          name,
          description: String((t && t.description) || "").slice(0, 800),
          inputSchema: t && t.inputSchema && typeof t.inputSchema === "object" ? t.inputSchema : null,
        });
      }
      cursor = res && res.nextCursor;
      if (!cursor) break;
    }
    return {
      tools,
      serverInfo: (init && init.serverInfo) || {},
      protocolVersion: String((init && init.protocolVersion) || ""),
    };
  });
}
async function mcpCallTool(rawServer, name, args) {
  return mcpRun(rawServer, (rpc) => rpc("tools/call", { name, arguments: args || {} }, MCP_CALL_TIMEOUT_MS));
}
function handleMcpApi(req, res, kind) {
  readJsonBody(req, res, 512 * 1024, async (data) => {
    try {
      if (kind === "tools") {
        const r = await mcpListTools(data.server);
        return sendJson(res, { ok: true, ...r });
      }
      const name = String(data.name || "").trim();
      if (!name) return sendJson(res, { ok: false, error: "缺少 MCP 工具名 name" }, 400);
      const args = data.args && typeof data.args === "object" && !Array.isArray(data.args) ? data.args : {};
      const result = await mcpCallTool(data.server, name, args);
      return sendJson(res, { ok: true, result });
    } catch (e) {
      return sendJson(res, { ok: false, error: mcpErrText(e) });
    }
  });
}

const server = http.createServer((req, res) => {
  const url = req.url || "/";

  if (req.method === "GET" && (url === "/api/health" || url.startsWith("/api/health?"))) {
    return sendJson(res, { ok: true, app: "EBMisc", author: "圆肖", port: PORT, runtime: "node" });
  }

  // 本地工具检查：探测本机已安装的解题基础工具（只读文件存在性，不执行程序、不外发）
  if (req.method === "GET" && (url.split("?")[0] === "/api/localtools")) {
    return sendJson(res, localToolsPayload());
  }
  // 外观偏好：界面风格 / 昼夜 / 主题配色 / 动效 → ui.conf.json（换浏览器、换端口、重开都能恢复）
  if (req.method === "GET" && url.split("?")[0] === "/api/prefs") {
    return sendJson(res, prefsPayload());
  }
  if (req.method === "POST" && url.split("?")[0] === "/api/prefs") {
    return readJsonBody(req, res, 16 * 1024, (data) => {
      const incoming = sanitizePrefs(data && typeof data.prefs === "object" && data.prefs ? data.prefs : data);
      if (!Object.keys(incoming).length) {
        return sendJson(res, { ok: false, error: "没有可保存的外观字段（style / theme / accent / motion）" }, 400);
      }
      const merged = { ...loadPrefs(), ...incoming, savedAt: new Date().toISOString() };
      if (!savePrefs(merged)) {
        return sendJson(res, { ok: false, error: "写入 ui.conf.json 失败（请检查目录写权限）" }, 500);
      }
      return sendJson(res, prefsPayload({ savedAt: merged.savedAt }));
    });
  }
  if (req.method === "POST" && url.split("?")[0] === "/api/localtools/set") {
    return handleLocalToolsSet(req, res);
  }
  if (req.method === "POST" && url.split("?")[0] === "/api/localtools/reset") {
    return handleLocalToolsReset(req, res);
  }

  // AI 解题助手：OpenAI 兼容接口转发（流式透传）
  if (req.method === "POST" && url.split("?")[0] === "/api/ai/chat") {
    return handleAiChat(req, res);
  }

  // AI 设置的 MCP 服务器：列出工具 / 调用工具（Streamable HTTP 或 stdio）
  if (req.method === "POST" && url.split("?")[0] === "/api/mcp/tools") {
    return handleMcpApi(req, res, "tools");
  }
  if (req.method === "POST" && url.split("?")[0] === "/api/mcp/call") {
    return handleMcpApi(req, res, "call");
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

const AI_BODY_LIMIT = 8 * 1024 * 1024;

/** POST /api/ai/chat — 转发 { baseUrl, apiKey, payload } 到 OpenAI 兼容接口并按块回传 */
function handleAiChat(req, res) {
  const chunks = [];
  let size = 0, tooBig = false;
  req.on("data", (c) => {
    size += c.length;
    if (size > AI_BODY_LIMIT) { tooBig = true; return; }
    chunks.push(c);
  });
  req.on("error", () => { try { res.destroy(); } catch { /* ignore */ } });
  req.on("end", async () => {
    if (tooBig) return sendJson(res, { ok: false, error: "请求体过大（上限 8 MB）" }, 413);
    let body;
    try { body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"); }
    catch { return sendJson(res, { ok: false, error: "请求体不是合法 JSON" }, 400); }
    const { baseUrl, apiKey, payload } = body || {};
    let target;
    try { target = new URL(String(baseUrl || "")); } catch { return sendJson(res, { ok: false, error: "接口地址不合法" }, 400); }
    if (target.protocol !== "http:" && target.protocol !== "https:") {
      return sendJson(res, { ok: false, error: "只支持 http/https 接口" }, 400);
    }
    if (!payload || typeof payload !== "object" || !Array.isArray(payload.messages)) {
      return sendJson(res, { ok: false, error: "缺少 messages" }, 400);
    }

    const ac = new AbortController();
    res.on("close", () => { if (!res.writableEnded) ac.abort(); });
    const headers = {
      "Content-Type": "application/json",
      "Accept": payload.stream ? "text/event-stream" : "application/json",
      "Accept-Encoding": "identity",
      "User-Agent": "EBMisc-AI-Proxy/1.0",
    };
    if (apiKey) headers.Authorization = "Bearer " + apiKey;

    try {
      const upstream = await fetch(target.href, { method: "POST", headers, body: JSON.stringify(payload), signal: ac.signal });
      res.writeHead(upstream.status, {
        "Content-Type": upstream.headers.get("content-type") || "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Accel-Buffering": "no",
        "X-Eb-Ai-Proxy": "node",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "cross-origin",
      });
      if (!upstream.body) { res.end(await upstream.text()); return; }
      const reader = upstream.body.getReader();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        res.write(Buffer.from(value));
      }
      res.end();
    } catch (e) {
      if (ac.signal.aborted) { try { res.end(); } catch { /* ignore */ } return; }
      const cause = e && e.cause ? (e.cause.code || e.cause.errors?.[0]?.code || "") : "";
      const msg = (e && e.message ? e.message : String(e)) + (cause ? `（${cause}）` : "");
      if (!res.headersSent) sendJson(res, { ok: false, error: "转发到模型接口失败：" + msg }, 502);
      else { try { res.end(); } catch { /* ignore */ } }
    }
  });
}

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
