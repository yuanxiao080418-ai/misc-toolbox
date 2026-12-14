/*
 * envPanel.js — 环境管理面板（顶栏下拉，懒检测本机环境）。
 *
 * 对标「码小妹 EBCrypto」工作台的环境面板：
 *   · 点开才检测（懒检测），关掉即止；
 *   · 纯静态 → 服务端模式；Start.py 在线 → 可读取本机工具版本；
 *   · 面板顶部固定声明「以下信息仅本地显示、绝不外发」；
 *   · 外观区：昼夜三态（跟随系统 / 浅色 / 深色）、分组调色板（24 套，切换时整套换肤）、动效开关；
 *   · 底部危险区：一键重置（二次确认 → 清 Cookie/缓存/本地数据 → 强制刷新）。
 *
 * 与 main.js 的耦合只走 window 钩子（__ebmiscTheme / __ebmiscToast），不反向 import。
 */
import { icon } from "./icons.js";

const LS = {
  theme: "ebmisc.theme",
  accent: "ebmisc.accent",
  motion: "ebmisc.motion",
  accentStyleId: "ebmisc-accent-vars",
};

/* ---------------- 轻量 DOM 工具 ---------------- */
function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null) continue;
    if (k === "class") n.className = v;
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
    else if (v === false) continue;            // 布尔属性：false 必须「不设」
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c == null) continue;
    n.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return n;
}
/** 图标载体：内部注入内联 SVG，尺寸交给 icon() 的 size。 */
function ic(name, size = 18) {
  const s = el("span", { class: "env-ic", "aria-hidden": "true" });
  s.innerHTML = icon(name, size);
  return s;
}

/* ---------------- 强调色：分组调色板 → 种子色生成两套主题的 primary 家族 ---------------- */
/* 分组与命名对齐参考工作台：M3 调色板 / 国风系列 / Lovely 系列。
   带第二个种子（双色）的项只用于色块渲染，主色取第一个种子。 */
const ACCENT_GROUPS = [
  {
    title: "M3 调色板",
    items: [
      { label: "谷歌蓝", seed: "#4285f4" },
      { label: "常青", seed: "#2f9e6f" },
      { label: "薰衣草", seed: "#b39ddb" },
      { label: "暖阳", seed: "#ffb84d" },
      { label: "石墨", seed: "#6f7276" },
    ],
  },
  {
    title: "国风系列",
    items: [
      { label: "曜金 VIP", seed: "#c8a45c" },
      { label: "夜青瓷", seed: "#4f8f93" },
      { label: "紫檀", seed: "#8a5a72" },
      { label: "松烟", seed: "#4f5450" },
      { label: "宣纸", seed: "#e3d6bd" },
    ],
  },
  {
    title: "Lovely 系列",
    items: [
      { label: "清昼浅蓝", seed: "#a8d8ea" },
      { label: "深夜湛蓝", seed: "#2b4c7e" },
      { label: "柔樱浅粉", seed: "#f7c2ce" },
      { label: "庭芜绿·姜红", seed: "#a3c293", seed2: "#d97b6c" },
      { label: "东方既白·鸢色", seed: "#dfe7f2", seed2: "#3d4a66" },
      { label: "春辰·桃夭粉", seed: "#f2a6b8" },
      { label: "挼蓝·绛纱色", seed: "#4a7ba7", seed2: "#9fd6cc" },
      { label: "林野脉冲", seed: "#5f8d4e" },
      { label: "珊瑚警报", seed: "#ff6f61" },
      { label: "霓虹频谱", seed: "#a561ff" },
      { label: "小小火花", seed: "#3567b7" },
      { label: "深海薄荷绿", seed: "#7fc3a6" },
      { label: "午夜蓝紫", seed: "#a79edc" },
      { label: "咖棕焦糖", seed: "#d2954f" },
      { label: "墨绿玫瑰", seed: "#cf838a" },
    ],
  },
];
const ALL_ACCENTS = ACCENT_GROUPS.flatMap((g) => g.items);
const DEFAULT_SEED = ALL_ACCENTS[0].seed;

function hexToHsl(hex) {
  let h = String(hex || "").trim().replace(/^#/, "");
  if (h.length === 3) h = h.split("").map((c) => c + c).join("");
  if (!/^[0-9a-f]{6}$/i.test(h)) return null;
  const r = parseInt(h.slice(0, 2), 16) / 255;
  const g = parseInt(h.slice(2, 4), 16) / 255;
  const b = parseInt(h.slice(4, 6), 16) / 255;
  const max = Math.max(r, g, b), min = Math.min(r, g, b);
  const l = (max + min) / 2;
  let s = 0, hue = 0;
  if (max !== min) {
    const d = max - min;
    s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
    if (max === r) hue = ((g - b) / d + (g < b ? 6 : 0)) / 6;
    else if (max === g) hue = ((b - r) / d + 2) / 6;
    else hue = ((r - g) / d + 4) / 6;
  }
  return { h: Math.round(hue * 360), s: Math.round(s * 100), l: Math.round(l * 100) };
}
const hsl = (h, s, l) => `hsl(${((h % 360) + 360) % 360} ${Math.max(0, Math.min(100, Math.round(s)))}% ${Math.max(0, Math.min(100, Math.round(l)))}%)`;
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));

/** 由种子生成整套方案（主色家族 + 中性表面），对齐参考工作台换肤时替换的 token 范围。
 *  参考工作台切一个调色板会同时改 --bg / --surface-1..4 / --on-surface / --outline*，
 *  所以整页氛围会跟着变；这里用同一套推导，保证两套主题都成立。 */
function schemeTokens(seed) {
  const base = hexToHsl(seed);
  if (!base) return null;
  const { h } = base;
  const s = clamp(base.s, 0, 100);
  const sat = (k, cap = 100) => Math.round(Math.min(s * k, cap));

  const dark = {
    "--primary": hsl(h, clamp(s * 0.9, 56, 90), 82),
    "--on-primary": hsl(h, clamp(s * 0.8, 45, 70), 17),
    "--primary-container": hsl(h, sat(0.52, 60), 32),
    "--on-primary-container": hsl(h, 86, 92),
    "--accent": hsl(h, sat(0.5, 46), 74),
    "--on-accent": hsl(h, 55, 16),

    "--bg": hsl(h, sat(0.26, 26), 8),
    "--surface": hsl(h, sat(0.26, 26), 10),
    "--surface-1": hsl(h, sat(0.24, 24), 12.5),
    "--surface-2": hsl(h, sat(0.22, 22), 15.5),
    "--surface-3": hsl(h, sat(0.2, 20), 19),
    "--surface-4": hsl(h, sat(0.18, 18), 22.5),

    "--on-surface": hsl(h, sat(0.14, 14), 91),
    "--on-surface-var": hsl(h, sat(0.16, 16), 76),
    "--outline": hsl(h, sat(0.14, 14), 58),
    "--outline-var": hsl(h, sat(0.18, 18), 31),
    "--shadow-soft": "rgba(0,0,0,.44)",
  };

  const light = {
    "--primary": hsl(h, clamp(s * 0.7 + 12, 30, 62), 33),
    "--on-primary": "#ffffff",
    "--primary-container": hsl(h, clamp(s * 0.85, 40, 90), 88),
    "--on-primary-container": hsl(h, 52, 16),
    "--accent": hsl(h, clamp(s * 0.6 + 8, 26, 55), 34),
    "--on-accent": "#ffffff",

    "--bg": hsl(h, sat(0.34, 32), 97.5),
    "--surface": hsl(h, sat(0.28, 26), 99.2),
    "--surface-1": hsl(h, sat(0.3, 28), 95.5),
    "--surface-2": hsl(h, sat(0.28, 26), 93),
    "--surface-3": hsl(h, sat(0.26, 24), 90),
    "--surface-4": hsl(h, sat(0.24, 22), 86.5),

    "--on-surface": hsl(h, sat(0.22, 20), 14),
    "--on-surface-var": hsl(h, sat(0.2, 18), 34),
    "--outline": hsl(h, sat(0.16, 14), 47),
    "--outline-var": hsl(h, sat(0.22, 20), 82),
    "--shadow-soft": "rgba(70,50,45,.16)",
  };
  return { dark, light };
}

/** 应用配色：dark/light 两套 token 写入一条 <style> 覆盖层。 */
function applyAccent(seed) {
  const tokens = schemeTokens(seed);
  if (!tokens) return false;
  const rule = (sel, vars) => `html[data-theme="${sel}"]{${Object.entries(vars).map(([k, v]) => `${k}:${v}`).join(";")}}`;
  let style = document.getElementById(LS.accentStyleId);
  if (!style) { style = document.createElement("style"); style.id = LS.accentStyleId; document.head.append(style); }
  style.textContent = rule("dark", tokens.dark) + rule("light", tokens.light);
  try { localStorage.setItem(LS.accent, seed); } catch { /* 隐私模式忽略 */ }
  return true;
}
function resetAccent() {
  document.getElementById(LS.accentStyleId)?.remove();
  try { localStorage.removeItem(LS.accent); } catch { /* 忽略 */ }
}
function currentAccent() {
  try { return localStorage.getItem(LS.accent) || null; } catch { return null; }
}
const normHex = (v) => (hexToHsl(v) ? String(v).trim().toLowerCase().replace(/^#/, (m) => m) : null);

/* ---------------- 动效偏好 ---------------- */
function applyMotion(reduced) {
  document.documentElement.classList.toggle("reduce-motion", !!reduced);
  try { localStorage.setItem(LS.motion, reduced ? "1" : "0"); } catch { /* 忽略 */ }
}

/* 启动即应用已保存的外观（避免刷新闪一下默认色） */
(function bootAppearance() {
  const seed = currentAccent();
  if (seed) applyAccent(seed);
  let motion = null;
  try { motion = localStorage.getItem(LS.motion); } catch { /* 忽略 */ }
  if (motion === null) {
    const prefers = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    if (prefers) document.documentElement.classList.add("reduce-motion");
  } else if (motion === "1") {
    document.documentElement.classList.add("reduce-motion");
  }
})();

/* ---------------- 环境检测 ---------------- */
const DETECT_TIMEOUT = 1400;
async function fetchJson(url, ms) {
  const ctrl = new AbortController();
  const id = setTimeout(() => ctrl.abort(), ms);
  try {
    const r = await fetch(url, { signal: ctrl.signal, cache: "no-store" });
    if (!r.ok) return { ok: false, status: r.status };
    return { ok: true, data: await r.json() };
  } catch (e) {
    return { ok: false, error: e.name === "AbortError" ? "timeout" : "network" };
  } finally { clearTimeout(id); }
}

/** 返回 { mode: "file" | "server" | "local", local?, note? } */
async function detectEnvironment() {
  if (location.protocol === "file:") return { mode: "file" };
  const r = await fetchJson(`${location.origin}/api/env`, DETECT_TIMEOUT);
  if (r.ok && r.data) return { mode: "local", local: r.data };
  return { mode: "server", note: r.status ? `本机检测接口返回 ${r.status}` : "本机检测接口不可用" };
}

/** 本机写接口（连接工具、解包）：只发到 127.0.0.1 上的 Start.py。 */
async function postJson(url, payload, ms = 9000) {
  const ctrl = new AbortController();
  const id = setTimeout(() => ctrl.abort(), ms);
  try {
    const r = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
      signal: ctrl.signal,
    });
    const data = await r.json().catch(() => null);
    return { ok: !!(r.ok && data && data.ok), status: r.status, data };
  } catch (e) {
    return { ok: false, status: 0, data: null, error: e.name === "AbortError" ? "timeout" : "network" };
  } finally { clearTimeout(id); }
}

/* ---------------- 面板骨架 ---------------- */
let _panel = null;
let _detecting = false;
let _offDocClick = null;
let _anchor = null;

const reposition = () => positionPanel(_anchor);

export function openEnvPanel(anchor) {
  if (_panel) { closeEnvPanel(); return; }
  _anchor = anchor;
  _panel = el("div", { class: "env-panel", role: "dialog", "aria-label": "环境管理" });
  _panel.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    e.preventDefault(); e.stopPropagation();
    closeEnvPanel();
    anchor?.focus();
  });
  document.body.append(_panel);
  _panel.append(renderPanelContent({ mode: "detecting" }));
  positionPanel(anchor);
  window.addEventListener("resize", reposition);
  window.visualViewport?.addEventListener("resize", reposition);
  window.visualViewport?.addEventListener("scroll", reposition);
  runDetect();
  setTimeout(() => {
    const onDoc = (e) => {
      if (!_panel) return;
      const path = typeof e.composedPath === "function" ? e.composedPath() : [];
      if (path.includes(_panel)) return;
      // 弹窗（连接工具 / 重置确认）挂在 body 上、在面板之外，
      // 点它里面的按钮不应被当成「点了面板外面」。
      if (e.target instanceof Element && e.target.closest(".env-connect-mask, .env-reset-mask")) return;
      if (e.target instanceof Node && !e.target.isConnected) return;
      if (!_panel.contains(e.target) && e.target !== anchor && !anchor?.contains(e.target)) closeEnvPanel();
    };
    if (_offDocClick) document.removeEventListener("click", _offDocClick);
    _offDocClick = onDoc;
    document.addEventListener("click", onDoc);
  }, 0);
}

export function closeEnvPanel() {
  window.removeEventListener("resize", reposition);
  window.visualViewport?.removeEventListener("resize", reposition);
  window.visualViewport?.removeEventListener("scroll", reposition);
  if (_offDocClick) { document.removeEventListener("click", _offDocClick); _offDocClick = null; }
  _panel?.remove();
  _panel = null;
  _detecting = false;
  _anchor = null;
}

function positionPanel(anchor) {
  if (!_panel || !anchor) return;
  const r = anchor.getBoundingClientRect();
  const vv = window.visualViewport;
  const w = vv?.width ?? window.innerWidth;
  const h = vv?.height ?? window.innerHeight;
  const ox = vv?.offsetLeft ?? 0, oy = vv?.offsetTop ?? 0;
  const pw = Math.min(384, Math.max(0, w - 16));
  const top = Math.max(oy + 8, Math.min(r.bottom + 8, oy + h - 120));
  _panel.style.top = `${top}px`;
  _panel.style.left = `${Math.max(ox + 8, Math.min(r.right - pw, ox + w - pw - 8))}px`;
  _panel.style.maxHeight = `${Math.max(160, oy + h - top - 12)}px`;
}

async function runDetect() {
  if (_detecting) return;
  _detecting = true;
  const target = _panel;
  const result = await detectEnvironment();
  _detecting = false;
  if (!target || !target.isConnected) return;
  const box = target.querySelector(".env-detect-box");
  if (box) { box.innerHTML = ""; box.append(renderDetectContent(result)); }
}

/* ---------------- 内容拼装 ---------------- */
function renderPanelContent(state) {
  const wrap = el("div", { class: "env-panel-inner" });

  wrap.append(
    el("div", { class: "env-panel-head" },
      el("div", { class: "env-panel-title" }, ic("computer", 20), "环境管理"),
      el("button", { class: "env-refresh-btn", type: "button", title: "重新检测", "aria-label": "重新检测", onclick: () => runDetect() }, ic("refresh", 18)),
    ),
    el("div", { class: "env-privacy-note" }, ic("lock", 17), "以下信息仅本地显示、绝不外发"),
  );

  const detectBox = el("div", { class: "env-detect-box" });
  detectBox.append(renderDetectContent(state));
  wrap.append(detectBox);

  wrap.append(renderThemeSection());
  wrap.append(renderAccentSection());
  wrap.append(renderMotionSection());
  wrap.append(renderResetSection());
  return wrap;
}

/* ---------------- 检测结果 ---------------- */
function renderDetectContent(state) {
  const box = el("div", { class: "env-detect-content" });

  if (state.mode === "detecting") {
    box.append(el("div", { class: "env-detecting" }, ic("refresh", 18), "检测中…"));
    return box;
  }
  if (state.mode === "file") {
    box.append(el("div", { class: "env-mode-tag server" }, ic("cloud_off", 17), "纯文件模式（file://）"));
    box.append(el("div", { class: "env-mode-note" },
      "直接用 file:// 打开时 ES module、WASM 与本地接口全部不可用。请运行 Start.py（或 Start-Windows.bat）后从 http://127.0.0.1 访问。"));
  } else if (state.mode === "local") {
    box.append(el("div", { class: "env-mode-tag local" }, ic("check", 17), "本地模式（Start.py 已连接）"));
  } else {
    box.append(el("div", { class: "env-mode-tag server" }, ic("cloud_off", 17), "服务端模式（本机接口不可用）"));
    box.append(el("div", { class: "env-mode-note" },
      `当前服务不提供 /api/env（${state.note || "非 Start.py 启动"}），仅显示浏览器信息。用 Start.py 启动即可读取 Python / Node / 7-Zip 版本。`));
  }

  box.append(renderBrowserSection());
  box.append(renderOfflineSection());
  if (state.mode === "local" && state.local) box.append(renderLocalSection(state.local));
  return box;
}

/* ---------------- 离线自检 ---------------- */
/* 逐项 HEAD 请求本地资源：全部命中说明断网后仍能完整运行（不需要任何 CDN）。 */
const OFFLINE_ASSETS = [
  ["主程序", "src/main.js"],
  ["核心模块", "src/core/dropfile.js"],
  ["zxing 扫码", "public/wasm/zxing/reader/zxing_reader.wasm"],
  ["steghide", "public/wasm/steghide/steghide.wasm"],
  ["7-Zip 引擎", "public/wasm/7z/7zz.wasm"],
];

function renderOfflineSection() {
  const sec = el("div", { class: "env-section" });
  sec.append(el("div", { class: "env-section-title" }, ic("cloud_off", 15), "离线自检"));

  const proto = location.protocol.replace(":", "");
  const isHttp = proto === "http" || proto === "https";
  const onLine = navigator.onLine !== false;

  sec.append(envRow("当前协议", isHttp ? `${proto}（本地服务）` : `${proto}（请改用本地服务启动）`));
  sec.append(envRow("网络状态", onLine ? "在线（本工具不依赖网络）" : "已断网（可正常使用）"));

  const box = el("div", { class: "env-offline-grid" });
  sec.append(box);

  if (!isHttp) {
    box.append(el("div", { class: "env-offline-note" },
      "file:// 下所有本地资源都会被浏览器拦下。双击 Start-Windows.bat，再从 http://127.0.0.1:8180 打开。"));
    return sec;
  }

  const rows = new Map();
  for (const [label] of OFFLINE_ASSETS) {
    const row = el("div", { class: "env-offline-row is-pending" },
      el("span", { class: "of-dot" }),
      el("span", { class: "of-label" }, label),
      el("span", { class: "of-state" }, "检查中"));
    rows.set(label, row);
    box.append(row);
  }

  let ok = 0;
  Promise.all(OFFLINE_ASSETS.map(async ([label, rel]) => {
    let good = false;
    try {
      const r = await fetch(new URL(rel, document.baseURI).href, { method: "HEAD", cache: "no-store" });
      good = r.ok;
    } catch { good = false; }
    const row = rows.get(label);
    if (!row) return;
    row.classList.remove("is-pending");
    row.classList.add(good ? "is-ok" : "is-bad");
    row.querySelector(".of-state").textContent = good ? "本地就绪" : "缺失";
    if (good) ok++;
  })).then(() => {
    const total = OFFLINE_ASSETS.length;
    if (box.querySelector(".env-offline-sum")) return;
    const bad = total - ok;
    box.append(el("div", { class: `env-offline-sum ${bad ? "is-bad" : "is-ok"}` },
      ic(bad ? "warning" : "check", 15),
      bad ? `${bad} 项本地资源缺失，对应能力将不可用` : `全部 ${total} 项本地资源就位，断网可完整运行`));
  });

  return sec;
}

function envRow(label, ...vals) {
  return el("div", { class: "env-row" },
    el("span", { class: "env-row-label" }, label),
    el("span", { class: "env-row-val" }, ...vals));
}

function renderBrowserSection() {
  const ua = navigator.userAgent || "unknown";
  const sec = el("div", { class: "env-section" });
  sec.append(el("div", { class: "env-section-title" }, ic("globe", 15), "浏览器"));
  sec.append(envRow("UA", ua));
  const cores = navigator.hardwareConcurrency || "?";
  const mem = navigator.deviceMemory ? `${navigator.deviceMemory} GB` : "—";
  sec.append(envRow("语言 / 核心", `${navigator.language || "?"} · ${cores} 核 · 内存 ${mem}`));
  const dpr = window.devicePixelRatio ? `${window.devicePixelRatio.toFixed(2)}×` : "?";
  sec.append(envRow("视口 / DPR", `${window.innerWidth}×${window.innerHeight} · ${dpr}`));

  const cap = [];
  cap.push(`WASM ${typeof WebAssembly === "object" ? "✓" : "✗"}`);
  cap.push(`SAB ${typeof SharedArrayBuffer === "function" ? "✓" : "✗"}`);
  cap.push(`Worker ${typeof Worker === "function" ? "✓" : "✗"}`);
  cap.push(`Offscreen ${typeof OffscreenCanvas === "function" ? "✓" : "✗"}`);
  sec.append(envRow("能力", cap.join(" · ")));
  return sec;
}

function renderLocalSection(env) {
  const sec = el("div", { class: "env-section" });
  sec.append(el("div", { class: "env-section-title" }, ic("cpu", 15), "系统 / 本机工具"));

  const sys = [env.platform, env.release, env.machine].filter(Boolean).join(" ");
  if (sys) sec.append(envRow("平台", sys));
  if (env.hostname) sec.append(envRow("主机", env.hostname));
  const rt = [env.python && `Python ${env.python}`, env.arch].filter(Boolean).join(" · ");
  if (rt) sec.append(envRow("运行时", rt));

  const tools = env.tools || {};
  for (const key of ["python", "node", "sevenzip", "ffmpeg"]) {
    const t = tools[key];
    if (!t) continue;
    sec.append(renderToolRow(key, t));
  }
  if (env.note) sec.append(el("div", { class: "env-mode-note" }, env.note));
  return sec;
}

/** 单个工具：名称 + 版本 + 实际路径 + 连接/更换按钮。 */
function renderToolRow(key, t) {
  const row = el("div", { class: "env-tool-row" + (t.ok ? "" : " miss"), "data-tool": key });
  const tagText = !t.ok ? "未连接"
    : t.bundled ? "随包内置"
      : t.source === "runtime" ? "运行时"
        : t.source === "config" ? "已连接" : "已检测";
  const btnText = !t.ok ? "连接" : t.source === "config" ? "更换" : "指定";
  row.append(el("div", { class: "env-tool-main" },
    el("div", { class: "env-tool-head" },
      el("span", { class: "env-tool-name" }, t.label || key),
      el("span", { class: "env-tool-tag " + (t.ok ? "ok" : "miss") }, tagText)),
    el("div", { class: "env-tool-version" }, t.ok ? t.version : "未检测到可执行文件"),
    t.ok && t.path ? el("div", { class: "env-tool-path", title: t.path }, t.path) : null));
  if (t.connectable) {
    const btn = el("button", { class: "env-tool-btn", type: "button", title: "指定可执行文件路径" }, btnText);
    btn.addEventListener("click", () => openConnectDialog(key, t));
    row.append(btn);
  }
  return row;
}

/** 连接工具弹窗：手填路径 / 自动检测，成功后刷新面板。 */
function openConnectDialog(key, t) {
  const prevFocus = document.activeElement;
  const mask = el("div", { class: "env-connect-mask" });
  const input = el("input", {
    class: "env-connect-input", type: "text", spellcheck: "false",
    placeholder: key === "sevenzip" ? "D:\\7-Zip\\7z.exe 或安装目录" : "可执行文件路径或安装目录",
    value: t.path || "",
  });
  const msg = el("div", { class: "env-connect-msg" });
  const setMsg = (text, kind = "") => {
    msg.className = "env-connect-msg" + (kind ? " " + kind : "");
    msg.textContent = text || "";
  };
  const btnAuto = el("button", { class: "env-connect-btn ghost", type: "button" }, ic("search", 15), "自动检测");
  const btnCancel = el("button", { class: "env-connect-btn ghost", type: "button" }, "取消");
  const btnOk = el("button", { class: "env-connect-btn primary", type: "button" }, ic("link", 15), "连接");

  const close = () => {
    document.removeEventListener("keydown", onEsc, true);
    mask.remove();
    prevFocus?.focus?.();
  };
  function onEsc(e) {
    if (e.key !== "Escape") return;
    e.preventDefault(); e.stopPropagation();
    close();
  }

  let busy = false;
  const setBusy = (v) => {
    busy = v;
    btnOk.disabled = v; btnAuto.disabled = v;
    btnOk.textContent = "";
    btnOk.append(ic(v ? "refresh" : "link", 15), v ? "验证中…" : "连接");
  };
  const applyEnv = (env) => {
    if (env) refreshEnvView(env);
  };

  const doConnect = async () => {
    if (busy) return;
    const path = input.value.trim();
    if (!path) { setMsg("请先填路径，或点「自动检测」", "err"); input.focus(); return; }
    setBusy(true); setMsg("正在调用该程序确认版本…", "info");
    const r = await postJson(`${location.origin}/api/tools/set`, { name: key, path });
    setBusy(false);
    if (!r.data) {
      setMsg(r.error === "timeout" ? "本机接口超时" : "连不上本机接口（请确认 Start.py 在运行）", "err");
      return;
    }
    if (!r.ok) { setMsg(r.data.error || `连接失败（${r.status}）`, "err"); return; }
    setMsg(`已连接：${r.data.version}`, "ok");
    applyEnv(r.data.env);
    setTimeout(close, 420);
  };

  const doAuto = async () => {
    if (busy) return;
    setBusy(true); setMsg("正在扫描 PATH 与常见安装目录…", "info");
    const r = await postJson(`${location.origin}/api/tools/detect`, { name: key }, 15000);
    setBusy(false);
    if (!r.data) { setMsg("连不上本机接口（请确认 Start.py 在运行）", "err"); return; }
    if (!r.ok) { setMsg(r.data.error || "未找到，请手动指定路径", "err"); return; }
    input.value = r.data.path || "";
    setMsg(`已找到：${r.data.version}`, "ok");
    applyEnv(r.data.env);
    setTimeout(close, 500);
  };

  btnCancel.addEventListener("click", close);
  btnOk.addEventListener("click", doConnect);
  btnAuto.addEventListener("click", doAuto);
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); doConnect(); } });
  mask.addEventListener("click", (e) => { if (e.target === mask) close(); });
  document.addEventListener("keydown", onEsc, true);

  mask.append(el("div", { class: "env-connect-dialog", role: "dialog", "aria-modal": "true", "aria-label": `连接 ${t.label || key}` },
    el("div", { class: "env-connect-title" }, ic("link", 18), `连接 ${t.label || key}`),
    el("div", { class: "env-connect-note" },
      "填可执行文件路径，或直接填安装目录（如 ", el("code", {}, "C:\\Program Files\\7-Zip"), "）。连接时会实际运行一次取版本，路径写入本机 ", el("code", {}, "tools.conf.json"), "。"),
    input, msg,
    el("div", { class: "env-connect-actions" }, btnAuto,
      el("div", { class: "env-connect-spacer" }), btnCancel, btnOk)));
  document.body.append(mask);
  input.focus({ preventScroll: true });
  try { input.setSelectionRange(input.value.length, input.value.length); } catch { /* 忽略 */ }
}

/** 重新渲染检测区（连接成功后不用重开面板）。 */
function refreshEnvView(env) {
  const box = _panel?.querySelector(".env-detect-box");
  if (!box) return;
  const scroll = _panel.scrollTop;
  box.innerHTML = "";
  box.append(renderDetectContent({ mode: "local", local: env }));
  _panel.scrollTop = scroll;
}

/* ---------------- 外观：昼夜三态 ---------------- */
const THEME_OPTS = [
  { id: "system", label: "跟随系统", iconName: "computer" },
  { id: "light", label: "亮色", iconName: "light_mode" },
  { id: "dark", label: "暗色", iconName: "dark_mode" },
];

function renderThemeSection() {
  const sec = el("div", { class: "env-section env-theme-box" });
  sec.append(el("div", { class: "env-section-title" }, ic("dark_mode", 15), "外观 · 昼夜"));
  const api = window.__ebmiscTheme;
  const cur = (api && api.get && api.get()) || "dark";
  const group = el("div", { class: "env-theme-toggle", role: "group", "aria-label": "昼夜模式" });

  for (const opt of THEME_OPTS) {
    const btn = el("button", {
      type: "button",
      class: "env-theme-btn" + (cur === opt.id ? " selected" : ""),
      "data-pref": opt.id,
      "aria-pressed": String(cur === opt.id),
      title: opt.label,
    }, ic(opt.iconName, 17), el("span", {}, opt.label));
    btn.addEventListener("click", () => {
      window.__ebmiscTheme?.set?.(opt.id);
      group.querySelectorAll("[data-pref]").forEach((b) => {
        const on = b.dataset.pref === opt.id;
        b.classList.toggle("selected", on);
        b.setAttribute("aria-pressed", String(on));
      });
    });
    group.append(btn);
  }
  sec.append(group);
  return sec;
}

/* ---------------- 外观：主题配色（分组调色板） ---------------- */
function renderAccentSection() {
  const sec = el("div", { class: "env-section env-accent-box" });
  sec.append(el("div", { class: "env-section-title" }, ic("palette", 15), "外观 · 主题配色"));
  sec.append(el("div", { class: "env-accent-note" }, "由种子色实时生成整套主色，纯本地计算，不改变功能语义色（红/绿/黄）。"));

  const saved = currentAccent();
  const savedNorm = saved ? normHex(saved) : null;
  const isSelected = (a) => (savedNorm ? normHex(a.seed) === savedNorm : a.seed === DEFAULT_SEED);

  const mark = (target) => {
    sec.querySelectorAll(".env-accent-card").forEach((b) => {
      const on = b === target;
      b.classList.toggle("selected", on);
      if (b.tagName === "BUTTON") b.setAttribute("aria-pressed", String(on));
    });
  };

  for (const g of ACCENT_GROUPS) {
    sec.append(el("div", { class: "env-accent-group-title" }, g.title));
    const grid = el("div", { class: "env-accent-grid", role: "group", "aria-label": g.title });
    for (const a of g.items) {
      const on = isSelected(a);
      const dotStyle = a.seed2
        ? `background:linear-gradient(135deg, ${a.seed} 0 48%, ${a.seed2} 48% 100%)`
        : `background:${a.seed}`;
      const card = el("button", {
        type: "button",
        class: "env-accent-card" + (on ? " selected" : ""),
        title: a.label, "aria-label": a.label, "data-seed": a.seed,
        "aria-pressed": String(on),
      },
        el("span", { class: "env-accent-dot", style: dotStyle }),
        el("span", { class: "env-accent-name" }, a.label));
      card.addEventListener("click", () => { applyAccent(a.seed); mark(card); });
      grid.append(card);
    }
    sec.append(grid);
  }

  // 自定义：色块本身就是取色器（label 包裹，避免 button 内嵌 input 的非法嵌套）
  const custom = el("input", {
    type: "color",
    class: "env-accent-custom",
    value: saved || DEFAULT_SEED,
    title: "自定义", "aria-label": "自定义强调色",
  });
  const customOn = !!(savedNorm && !ALL_ACCENTS.some((a) => normHex(a.seed) === savedNorm));
  const customCard = el("label", {
    class: "env-accent-card is-custom" + (customOn ? " selected" : ""),
    title: "自定义颜色",
  }, custom, el("span", { class: "env-accent-name" }, "自定义"));
  custom.addEventListener("input", (e) => { applyAccent(e.target.value); mark(customCard); });

  const resetBtn = el("button", { class: "env-accent-reset", type: "button" }, ic("restart", 15), "恢复默认");
  resetBtn.addEventListener("click", () => {
    resetAccent();
    mark(sec.querySelector(".env-accent-card"));
    custom.value = DEFAULT_SEED;
  });
  sec.append(el("div", { class: "env-accent-foot" }, customCard, resetBtn));
  return sec;
}

/* ---------------- 外观：动效 ---------------- */
function renderMotionSection() {
  const sec = el("div", { class: "env-section" });
  sec.append(el("div", { class: "env-section-title" }, ic("bolt", 15), "外观 · 动效"));
  const reduced = document.documentElement.classList.contains("reduce-motion");
  const input = el("input", { type: "checkbox", id: "envReduceMotion", "aria-describedby": "envReduceNote" });
  input.checked = reduced;
  input.addEventListener("change", () => applyMotion(input.checked));
  sec.append(el("label", { class: "env-switch-row", for: "envReduceMotion" },
    el("span", { class: "env-switch-copy" },
      el("span", { class: "env-switch-label" }, "减弱动效"),
      el("span", { class: "env-switch-note", id: "envReduceNote" }, "关闭过渡与入场动画，长列表滚动更稳（跟随系统时会自动预置）")),
    el("span", { class: "env-switch" }, input, el("span", { class: "env-switch-track" }), el("span", { class: "env-switch-knob" }))));
  return sec;
}

/* ---------------- 危险区：一键重置 ---------------- */
function renderResetSection() {
  const sec = el("div", { class: "env-section env-reset-box" });
  sec.append(el("div", { class: "env-section-title" }, ic("warning", 15), "重置"));
  sec.append(el("div", { class: "env-reset-note" },
    "清除本站全部本地数据（收藏、最近使用、外观设置、草稿、Cookie、缓存），程序回到首次使用的状态。"));
  const btn = el("button", { class: "env-reset-btn", type: "button" }, ic("restart", 17), "一键重置程序");
  btn.addEventListener("click", confirmHardReset);
  sec.append(btn);
  return sec;
}

function confirmHardReset() {
  const prevFocus = document.activeElement;
  const mask = el("div", { class: "env-reset-mask" });
  const cancel = el("button", { class: "env-reset-btn-cancel", type: "button" }, "取消");
  const ok = el("button", { class: "env-reset-btn-ok", type: "button" }, ic("restart", 16), "确认重置");
  const closed = () => {
    if (mask._closing) return;
    mask._closing = true;
    mask.classList.add("env-reset-closing");
    setTimeout(() => mask.remove(), 240);
  };
  cancel.addEventListener("click", () => { closed(); prevFocus?.focus?.(); });
  ok.addEventListener("click", () => { closed(); hardResetApp(); });
  mask.addEventListener("click", (e) => { if (e.target === mask) closed(); });
  document.addEventListener("keydown", function onEsc(e) {
    if (e.key !== "Escape") return;
    e.preventDefault();
    document.removeEventListener("keydown", onEsc);
    closed();
  });
  mask.append(el("div", { class: "env-reset-dialog", role: "alertdialog", "aria-modal": "true", "aria-label": "一键重置程序？" },
    el("div", { class: "env-reset-dialog-icon" }, ic("warning", 24)),
    el("div", { class: "env-reset-dialog-title" }, "一键重置程序？"),
    el("div", { class: "env-reset-dialog-body" }, "将清除 Cookie、缓存与全部本地数据（收藏 / 最近使用 / 外观设置都会消失），随后强制刷新。此操作不可撤销。"),
    el("div", { class: "env-reset-dialog-actions" }, cancel, ok)));
  document.body.append(mask);
  ok.focus({ preventScroll: true });
}

async function hardResetApp() {
  try { localStorage.clear(); } catch { /* 隐私模式 */ }
  try { sessionStorage.clear(); } catch { /* 忽略 */ }
  try {
    for (const c of document.cookie.split(";")) {
      const name = c.split("=")[0].trim();
      if (!name) continue;
      for (const p of ["/", location.pathname]) {
        document.cookie = `${name}=;expires=Thu, 01 Jan 1970 00:00:00 GMT;path=${p}`;
      }
    }
  } catch { /* 忽略 */ }
  try {
    if (window.caches) {
      const keys = await caches.keys();
      await Promise.all(keys.map((k) => caches.delete(k)));
    }
  } catch { /* 忽略 */ }
  try {
    if (navigator.serviceWorker) {
      const regs = await navigator.serviceWorker.getRegistrations();
      await Promise.all(regs.map((r) => r.unregister()));
    }
  } catch { /* 忽略 */ }
  location.reload();
}
