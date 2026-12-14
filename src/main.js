/*
 * main.js — 应用外壳：路由、导航、首页一把梭、操作台、工具索引、套路手册。
 * 架构与「码小妹 EBCrypto」同构：声明式注册表驱动 UI，纯前端零外发。
 */
import { CATEGORIES, allOps, catById, catCount, getOp, opsByCat, searchOps, stats } from "./core/registry.js";
import { runOp, mergeParams, readFileBytes } from "./core/run.js";
import { smartDecode, autoSolve } from "./core/smart.js";
import { detectFile, bytesToText, probeText, summarize, clampText } from "./core/dropfile.js";
import { fmtSize, esc } from "./core/util.js";
import { icon } from "./ui/icons.js";
import { openEnvPanel } from "./ui/envPanel.js";
import { initGlobalDrop, hideGlobalDrop } from "./ui/dropzone.js";
import { TOOLS, TOOL_GROUPS, TOOL_ROOT, searchTools } from "../data/tools.js";
import { SCRIPTS, SCRIPT_GROUPS, SCRIPT_ROOT, searchScripts, scriptStats } from "../data/scripts.js";
import { KB } from "../data/kb.js";

/* 副作用导入：各功能模块自注册 */
import "./core/base.js";
import "./core/text.js";
import "./core/fancy.js";
import "./core/cn.js";
import "./core/radix.js";
import "./core/analyze.js";
import "./core/hash.js";
import "./core/imagefmt.js";
import "./core/qr.js";
import "./core/audio.js";
import "./core/filefmt.js";
import "./core/archive.js";
import "./core/archive7z.js";
import "./core/document.js";
import "./core/traffic.js";
import "./core/traffic2.js";
import "./core/log.js";
import "./core/log2.js";
import "./core/sbzl.js";
import "./core/serialize.js";
import "./core/guide.js";
import "./core/wasmtools.js";
import "./core/extras.js";
import "./core/buddha.js";
import "./core/miscscripts.js";
import "./core/zipdeep.js";
import "./core/onestep.js";
import { oneDirs, routeFile, dirMeta } from "./core/onestep.js";

/* ================= 状态 ================= */
const LS = {
  theme: "ebmisc.theme",
  nav: "ebmisc.nav",
  fav: "ebmisc.fav",
  recent: "ebmisc.recent",
};
const state = {
  themePref: localStorage.getItem(LS.theme) || "dark", // "system" | "light" | "dark"
  theme: "dark",
  navCollapsed: localStorage.getItem(LS.nav) === "1",
  favs: JSON.parse(localStorage.getItem(LS.fav) || "[]"),
  recent: JSON.parse(localStorage.getItem(LS.recent) || "[]"),
  opState: new Map(), // opId -> { dir, params, input, output }
  files: new Map(),    // opId -> { f1, f2 }
};

/* 主题偏好 → 实际主题（跟随系统时监听系统变化） */
const mqDark = window.matchMedia("(prefers-color-scheme: dark)");
const resolveTheme = (pref) => (pref === "system" ? (mqDark.matches ? "dark" : "light") : pref);
function applyThemePref(pref, persist = true) {
  state.themePref = pref;
  state.theme = resolveTheme(pref);
  document.documentElement.dataset.theme = state.theme;
  if (persist) localStorage.setItem(LS.theme, pref);
  // 昼夜切换已收进「环境」面板，顶栏不再放独立主题按钮
}
state.theme = resolveTheme(state.themePref);
document.documentElement.dataset.theme = state.theme;
mqDark.addEventListener?.("change", () => { if (state.themePref === "system") applyThemePref("system", false); });

/* ================= 小工具 ================= */
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

let toastTimer = null;
function toast(msg) {
  let el = $(".toast");
  if (!el) { el = document.createElement("div"); el.className = "toast"; document.body.appendChild(el); }
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 1900);
}

async function copyText(t) {
  try { await navigator.clipboard.writeText(t); toast("已复制"); }
  catch {
    const ta = document.createElement("textarea");
    ta.value = t; document.body.appendChild(ta); ta.select();
    document.execCommand("copy"); ta.remove(); toast("已复制");
  }
}

function download(name, bytes, mime = "application/octet-stream") {
  const blob = bytes instanceof Uint8Array ? new Blob([bytes], { type: mime }) : new Blob([bytes], { type: mime });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 4000);
}

function downloadText(name, text) {
  download(name, new TextEncoder().encode(text), "text/plain;charset=utf-8");
}

function saveRecent(id) {
  state.recent = [id, ...state.recent.filter((x) => x !== id)].slice(0, 8);
  localStorage.setItem(LS.recent, JSON.stringify(state.recent));
}

function toggleFav(id) {
  state.favs = state.favs.includes(id) ? state.favs.filter((x) => x !== id) : [...state.favs, id];
  localStorage.setItem(LS.fav, JSON.stringify(state.favs));
  renderNav();
}

/* ================= 顶栏 ================= */
function initTopbar() {
  applyThemePref(state.themePref, false);

  // 环境面板入口（与密码学工具箱同序：关于 → 环境）
  const btnEnv = $("#btnEnv");
  if (btnEnv) {
    btnEnv.innerHTML = icon("tune", 19) + `<span class="label">环境</span>`;
    btnEnv.addEventListener("click", (e) => openEnvPanel(e.currentTarget));
  }
  // 面板只经 window 钩子读写主题偏好，不暴露内部状态
  window.__ebmiscTheme = { get: () => state.themePref, set: (pref) => applyThemePref(pref) };
  window.__ebmiscToast = toast;

  $("#btnAbout").addEventListener("click", openAbout);
  $("#btnMenu").addEventListener("click", () => $(".sidenav").classList.toggle("open"));

  const input = $("#opSearchInput");
  const panel = $("#opSearchPanel");
  let active = -1;

  const renderSearch = () => {
    const q = input.value.trim();
    if (!q) { panel.innerHTML = ""; panel.classList.remove("open"); return; }
    const list = searchOps(q, 12);
    if (!list.length) {
      panel.innerHTML = `<div class="search-item muted">没有匹配的操作</div>`;
      panel.classList.add("open");
      return;
    }
    panel.innerHTML = list.map((op, i) => `
      <div class="search-item${i === active ? " on" : ""}" data-id="${op.id}">
        ${icon(catById(op.cat)?.icon || "tag", 18)}
        <div class="si-main">
          <div class="si-name">${esc(op.name)}</div>
          <div class="si-desc">${esc(op.desc || "")}</div>
        </div>
        <span class="si-cat">${esc(catById(op.cat)?.name || "")}</span>
      </div>`).join("");
    panel.classList.add("open");
    $$(".search-item", panel).forEach((el) => {
      el.addEventListener("mousedown", (e) => { e.preventDefault(); go(`#/op/${el.dataset.id}`); input.value = ""; panel.classList.remove("open"); });
    });
  };

  input.addEventListener("input", () => { active = -1; renderSearch(); });
  input.addEventListener("focus", renderSearch);
  input.addEventListener("keydown", (e) => {
    const items = $$(".search-item[data-id]", panel);
    if (e.key === "ArrowDown") { e.preventDefault(); active = Math.min(active + 1, items.length - 1); renderSearch(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); active = Math.max(active - 1, 0); renderSearch(); }
    else if (e.key === "Enter") {
      e.preventDefault();
      if (active >= 0 && items[active]) go(`#/op/${items[active].dataset.id}`);
      else if (items[0]) go(`#/op/${items[0].dataset.id}`);
      input.value = ""; panel.classList.remove("open"); input.blur();
    } else if (e.key === "Escape") { panel.classList.remove("open"); input.blur(); }
  });
  document.addEventListener("click", (e) => {
    if (!e.target.closest(".topbar-search")) panel.classList.remove("open");
  });
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); input.focus(); input.select(); }
  });
}

/* ================= 导航 ================= */
function renderNav() {
  const nav = $("#sidenav");
  const cur = location.hash || "#/home";
  const favHtml = state.favs.length
    ? `<div class="nav-sep"></div><div class="nav-tip">收藏（${state.favs.length}）</div>` +
      state.favs.map((id) => {
        const op = getOp(id);
        if (!op) return "";
        return `<button class="nav-item${cur === `#/op/${id}` ? " on" : ""}" data-go="#/op/${id}">
          ${icon("star", 18)}<span class="label">${esc(op.name)}</span></button>`;
      }).join("")
    : "";
  const recentHtml = state.recent.length
    ? `<div class="nav-sep"></div><div class="nav-tip">最近使用</div>` +
      state.recent.slice(0, 5).map((id) => {
        const op = getOp(id);
        if (!op) return "";
        return `<button class="nav-item" data-go="#/op/${id}">${icon("clock", 17)}<span class="label">${esc(op.name)}</span></button>`;
      }).join("")
    : "";

  nav.innerHTML = `
    <div class="nav-head">
      <span class="t">功能分类</span>
      <button class="icon-btn nav-toggle" id="navToggle" title="折叠/展开">${icon("menu", 18)}</button>
    </div>
    <div class="nav-list">
      ${CATEGORIES.map((c) => {
        const n = c.id === "home" ? 1 : c.id === "scripts" ? SCRIPTS.length : catCount(c.id);
        const active = cur === "#/home" && c.id === "home" || cur === `#/cat/${c.id}` || (cur.startsWith("#/op/") && getOp(cur.slice(5))?.cat === c.id);
        if (c.page) {
          return `<button class="nav-item${cur === `#/${c.page}` ? " on" : ""}" data-go="#/${c.page}">
            ${icon(c.icon, 19)}<span class="label">${c.name}</span>${n ? `<span class="nav-count">${n}</span>` : ""}</button>`;
        }
        return `<button class="nav-item${active ? " on" : ""}" data-go="${c.id === "home" ? "#/home" : `#/cat/${c.id}`}">
          ${icon(c.icon, 19)}<span class="label">${c.name}</span>${c.id === "home" ? "" : `<span class="nav-count">${n}</span>`}</button>`;
      }).join("")}
      ${favHtml}${recentHtml}
      <div class="nav-sep"></div>
      <div class="nav-tip">纯前端 · 零外发<br>文件只在本机解析</div>
    </div>`;
  nav.classList.toggle("collapsed", state.navCollapsed);
  $$("[data-go]", nav).forEach((el) => el.addEventListener("click", () => { go(el.dataset.go); nav.classList.remove("open"); }));
  $("#navToggle")?.addEventListener("click", () => {
    state.navCollapsed = !state.navCollapsed;
    localStorage.setItem(LS.nav, state.navCollapsed ? "1" : "0");
    nav.classList.toggle("collapsed", state.navCollapsed);
  });
}

function go(hash) {
  if (location.hash === hash) route();
  else location.hash = hash;
}

/* ================= 路由 ================= */
function route() {
  const h = location.hash || "#/home";
  const ws = $("#workspace");
  ws.scrollTop = 0;
  showLoading(false);
  if (h.startsWith("#/op/")) {
    const id = h.slice(5);
    const op = getOp(id);
    if (!op) { ws.innerHTML = `<div class="card">找不到操作：${esc(id)}</div>`; return; }
    renderOp(op);
    saveRecent(id);
  } else if (h.startsWith("#/cat/")) {
    renderCategory(h.slice(6));
  } else if (h === "#/tools") renderTools();
  else if (h === "#/onestep") renderOneStep();
  else if (h === "#/scripts") renderScripts();
  else if (h === "#/kb") renderKB();
  else renderHome();
  renderNav();
}

function showLoading(on) { $("#loading")?.remove(); }

/* ================= 首页 ================= */
let smartResults = [];

const EMPTY_RESULT = `
  <div class="empty-state">
    ${icon("sparkles", 26)}
    <div class="es-t">还没有结果</div>
    <div class="es-d">粘贴密文后点「一键求解」：先嗅探题型，再自动跑凯撒 / 仿射 / 维吉尼亚 / 栅栏 / 单表替换等无密钥破解，同时递归展开编码链（默认 3 层）。文件也可直接拖进上面的投放区。</div>
  </div>`;
const NORESULT = (msg, title = "没找到可信的解码链") => `
  <div class="empty-state is-warn">
    ${icon("info", 26)}
    <div class="es-t">${esc(title)}</div>
    <div class="es-d">${esc(msg || "可试：把解析层数调到 4 层、在 crib 里填 flag 关键字，或进「分析」分类手动指定参数。")}</div>
  </div>`;

function renderHome() {
  const st = stats();
  const ws = $("#workspace");
  ws.innerHTML = `
    <section class="hero">
      <h1>杂货铺 · <span class="accent">EBMisc</span></h1>
      <p>通用杂项工具箱：编码解码、图片/音频/文档隐写、文件结构、流量取证、日志与序列化——${st.ops} 个操作覆盖 ${st.cats} 个分类，全部在浏览器本地执行，不上传任何数据。</p>
      <div class="hero-stats">
        <span class="chip chip-primary">${icon("bolt", 14)} ${st.ops} 个操作</span>
        <span class="chip">${icon("grid", 14)} ${st.cats} 个分类</span>
        <span class="chip">${icon("lock", 14)} 纯本地 · 零外发</span>
        <span class="chip chip-accent">作者 圆肖</span>
      </div>
    </section>

    <div class="smart-card">
      <div class="smart-head">${icon("bolt", 20)}<span class="t">一键求解</span>
        <span class="chip">嗅探题型 · 无密钥破解 · 编码链</span></div>
      <textarea id="smartInput" placeholder="粘贴密文（base64 / uu / xx / hex / 摩斯 / 栅栏 / DNA / 零宽 / 凯撒 / 维吉尼亚 …），或把文件拖到这里"></textarea>
      <div class="smart-ctl">
        <button class="btn btn-filled" id="smartRun">${icon("play", 17)} 一键求解</button>
        <label>解析层数</label>
        <select id="smartDepth">
          <option value="1">1 层</option><option value="2">2 层</option><option value="3" selected>3 层</option><option value="4">4 层</option>
        </select>
        <label>目标特征 (crib)</label>
        <input type="text" id="smartCrib" placeholder="flag|ctf|ISCTF  （留空=按语言模型排序）" style="flex:1 1 200px">
        <button class="btn btn-outlined btn-sm" id="smartClear">${icon("trash", 15)} 清空</button>
      </div>
      <div class="smart-drop" id="smartDrop">${icon("upload", 18)} 拖入文件：自动识别类型并给出对应操作</div>
      <div id="smartHints"></div>
    </div>

    <div class="section-title">${icon("sparkles", 19)} 求解结果<span class="sub" id="resultCount"></span>
      <button class="btn btn-text btn-sm rp-clear" id="resultClear">${icon("trash", 14)} 清空结果</button>
    </div>
    <div id="smartReason"></div>
    <div class="result-panel">
      <div class="result-list" id="smartResults">${EMPTY_RESULT}</div>
    </div>

    <div class="section-title">${icon("grid", 19)} 按分类进入<span class="sub">共 ${st.ops} 个操作</span></div>
    <div class="cat-grid">
      ${CATEGORIES.filter((c) => c.id !== "home").map((c) => `
        <div class="cat-card" data-go="${c.page ? `#/${c.page}` : `#/cat/${c.id}`}">
          ${icon(c.icon, 22)}
          <div class="cc-main">
            <div class="cc-name">${c.name}</div>
            <div class="cc-sub">${c.page ? "独立页面" : "点击查看操作列表"}</div>
          </div>
          <span class="cc-count">${c.page ? "—" : catCount(c.id)}</span>
        </div>`).join("")}
    </div>
  `;

  $$(".cat-card").forEach((el) => el.addEventListener("click", () => go(el.dataset.go)));

  const input = $("#smartInput");
  const saved = state.opState.get("__smart");
  if (saved?.input) input.value = saved.input;
  input.addEventListener("input", () => {
    state.opState.set("__smart", { input: input.value });
  });

  $("#smartRun").addEventListener("click", doSmartDecode);
  $("#smartClear").addEventListener("click", () => {
    input.value = "";
    smartResults = [];
    $("#smartResults").innerHTML = EMPTY_RESULT;
    delete $("#smartResults").dataset.all;
    $("#resultCount").textContent = "";
    $("#smartHints").innerHTML = "";
    $("#smartReason").innerHTML = "";
    state.opState.set("__smart", { input: "" });
  });
  $("#resultClear")?.addEventListener("click", () => {
    smartResults = [];
    $("#smartResults").innerHTML = EMPTY_RESULT;
    delete $("#smartResults").dataset.all;
    $("#resultCount").textContent = "";
    $("#smartReason").innerHTML = "";
  });
  input.addEventListener("keydown", (e) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") doSmartDecode(); });

  const drop = $("#smartDrop");
  const fileInput = document.createElement("input");
  fileInput.type = "file";
  drop.addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", () => { if (fileInput.files[0]) handleDroppedFiles([fileInput.files[0]]); });
  ["dragover", "dragenter"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => {
    e.preventDefault();
    e.stopPropagation();
    hideGlobalDrop();
    const f = e.dataTransfer.files[0];
    if (f) handleDroppedFiles([f]);
  });
  input.addEventListener("dragover", (e) => e.preventDefault());
  input.addEventListener("drop", (e) => {
    e.preventDefault();
    e.stopPropagation();
    hideGlobalDrop();
    const f = e.dataTransfer.files[0];
    if (f) handleDroppedFiles([f]);
  });

  if (smartResults.length) renderSmartResults();
}

/* ================= 全站拖拽分派 ================= */
/*
 * 所有页面拖入文件都走这里。按「当前在哪个页 + 文件是什么」决定动作：
 *   文件操作页 + 类型匹配   → 直接载入投放区
 *   文件操作页 + 类型不匹配 → 仍然载入，并提示更合适的操作（一个按钮就能转过去）
 *   文本操作页 + 文本       → 直接填进输入框，输入框下给一行识别摘要
 *   文本操作页 + 二进制     → 弹浮层给推荐操作（无法就地当文本处理）
 *   首页       + 文本       → 填进一键求解框
 *   首页 / 其他 + 二进制    → 浮层列出识别结果与推荐操作
 */
async function handleDroppedFiles(files) {
  const file = files[0];
  if (!file) return;
  if (files.length > 1) toast(`一次只处理第一个文件（共 ${files.length} 个）`);

  let bytes;
  try { bytes = await readFileBytes(file); }
  catch (e) { toast(`读取失败：${e.message}`); return; }

  const d = detectFile(bytes, file.name);
  const h = location.hash || "#/home";
  if (h === "#/onestep") { openOneStepWith(file); return; }
  const m = h.match(/^#\/op\/(.+)$/);
  const op = m ? getOp(m[1]) : null;

  // ---- 文件操作页 ----
  if (op && op.kind === "file") {
    const rec = state.files.get(op.id);
    // 双图操作：第一格已满就把新文件放到第二格
    const idx = (op.fileCount || 1) === 2 && rec?.f1 ? 2 : 1;
    attachFile(op, idx, { name: file.name, type: file.type, bytes });
    renderDropAdvice(op, d, file, bytes);
    return;
  }

  // ---- 文本操作页 ----
  // guide 类页面没有输入框，落到下面的浮层分支
  if (op && op.kind !== "file") {
    if (d.isText && $("#ioInput")) {
      fillTextInput(op, d, file);
      return;
    }
    showDropSheet(file, d, bytes, { from: op.id });
    return;
  }

  // ---- 首页 ----
  if (h === "#/home") {
    if (d.isText) {
      const box = $("#smartInput");
      if (box) {
        const c = clampText(d.text);
        box.value = c.text;
        state.opState.set("__smart", { input: c.text });
        renderSmartReadback(file, d, bytes, c);
        toast(`已读入文本：${summarize(d)}${c.truncated ? "（已截断）" : ""}`);
        return;
      }
    }
    showDropSheet(file, d, bytes, { from: "home" });
    return;
  }

  // ---- 分类 / 手册 / 工具索引 ----
  showDropSheet(file, d, bytes, { from: "other" });
}

/** 文本操作页：把文件内容填进输入框 */
function fillTextInput(op, d, file) {
  const ta = $("#ioInput");
  if (!ta) return;
  const c = clampText(d.text);
  ta.value = c.text;
  const s = state.opState.get(op.id) || {};
  s.input = c.text;
  state.opState.set(op.id, s);
  updateMeta();

  // 输入框下方给一行识别摘要 + 可能的更合适操作
  const pane = ta.closest(".io-pane");
  let bar = pane?.querySelector(".io-filebar");
  if (!bar) {
    bar = document.createElement("div");
    bar.className = "io-filebar";
    pane?.appendChild(bar);
  }
  const better = d.hint?.op && d.hint.op !== op.id ? getOp(d.hint.op) : null;
  bar.innerHTML = `
    ${icon("file", 14)}
    <span class="fb-name">${esc(file.name)}</span>
    <span class="fb-meta">${esc(summarize(d))}${c.truncated ? ` · 已截断（原 ${c.total} 字符）` : ""}</span>
    ${better ? `<button class="btn btn-tonal btn-sm" data-op="${better.id}">${icon("arrow", 13)} 更适合：${esc(better.name)}</button>` : ""}
    ${!d.isText ? "" : ""}
    <button class="btn btn-text btn-sm" data-fb="close">忽略</button>`;
  bar.querySelector("[data-fb=close]")?.addEventListener("click", () => bar.remove());
  bar.querySelector("[data-op]")?.addEventListener("click", (e) => {
    const id = e.currentTarget.dataset.op;
    const t = getOp(id);
    if (!t) return;
    state.opState.set(id, { ...(state.opState.get(id) || {}), input: d.text });
    go(`#/op/${id}`);
  });
  toast(`已读入：${summarize(d)}`);
}

/** 文件操作页：类型不匹配时在运行栏下方给一条可跳转的建议 */
function renderDropAdvice(op, d, file, bytes) {
  const host = $(".file-row")?.parentElement;
  if (!host) return;
  host.querySelector(".drop-advice")?.remove();
  const bestId = d.ops.find((id) => id !== op.id && getOp(id));
  if (!bestId) return;
  const best = getOp(bestId);
  const div = document.createElement("div");
  div.className = "drop-advice";
  div.innerHTML = `${icon("info", 15)}
    <span>识别为 <b>${esc(d.label)}</b>${d.isText ? ` · ${esc(d.encoding)}` : ""}，当前操作未必最合适。</span>
    <button class="btn btn-tonal btn-sm" data-op="${best.id}">${icon("arrow", 13)} 转到 ${esc(best.name)}</button>
    <button class="btn btn-text btn-sm" data-adv="close">留在本页</button>`;
  $(".file-row")?.insertAdjacentElement("afterend", div);
  div.querySelector("[data-adv=close]")?.addEventListener("click", () => div.remove());
  div.querySelector("[data-adv]")?.addEventListener("click", () => div.remove());
  div.querySelector("[data-op]")?.addEventListener("click", (e) => {
    state.opState.set(best.id, { ...(state.opState.get(best.id) || {}), pendingFile: { name: file.name, type: file.type, bytes } });
    go(`#/op/${best.id}`);
  });
}

/** 首页：文本读入后的回执卡片 */
function renderSmartReadback(file, d, bytes, c) {
  const host = $("#smartHints");
  if (!host) return;
  host.innerHTML = `
    <div class="card drop-readback" style="margin-top:12px">
      <div class="drb-head">${icon("file", 18)}<b>${esc(file.name)}</b>
        <span class="chip">${fmtSize(bytes.length)}</span>
        <span class="chip chip-accent">${esc(d.label)}</span>
        <span class="chip">${esc(d.encoding)}</span>
        ${d.hint ? `<span class="chip chip-primary">${esc(d.hint.name)}</span>` : ""}
      </div>
      <div class="drb-actions">
        <button class="btn btn-filled btn-sm" data-drb="solve">${icon("bolt", 14)} 直接求解</button>
        ${d.hint?.op && getOp(d.hint.op) ? `<button class="btn btn-tonal btn-sm" data-drb="op" data-op="${d.hint.op}">${icon("arrow", 14)} ${esc(getOp(d.hint.op).name)}</button>` : ""}
        ${c.truncated ? `<span class="chip">已截断到 ${c.text.length} 字符</span>` : ""}
      </div>
    </div>`;
  host.querySelector("[data-drb=solve]")?.addEventListener("click", () => doSmartDecode());
  host.querySelector("[data-drb=op]")?.addEventListener("click", (e) => {
    const id = e.currentTarget.dataset.op;
    state.opState.set(id, { ...(state.opState.get(id) || {}), input: d.text });
    go(`#/op/${id}`);
  });
}

/** 浮层：识别结果 + 推荐操作，用于二进制文件无处安放的场景 */
function showDropSheet(file, d, bytes, ctx = {}) {
  const back = ctx.from && getOp(ctx.from);
  const ops = d.ops.map((id) => getOp(id)).filter(Boolean).slice(0, 6);
  let mask = $("#dropSheetMask");
  if (!mask) {
    mask = document.createElement("div");
    mask.id = "dropSheetMask";
    mask.className = "modal-mask";
    document.body.appendChild(mask);
    mask.addEventListener("click", (e) => { if (e.target === mask) mask.classList.remove("open"); });
  }
  mask.innerHTML = `
    <div class="modal drop-sheet">
      <div class="ds-head">
        <div class="ds-ico">${icon(d.kind === "text" ? "file" : "hexview", 24)}</div>
        <div>
          <div class="ds-name">${esc(file.name)}</div>
          <div class="ds-meta">${esc(summarize(d))}</div>
        </div>
      </div>
      <div class="ds-rows">
        <div class="ds-row"><span>识别类型</span><b>${esc(d.label)}</b></div>
        <div class="ds-row"><span>文件大小</span><b>${fmtSize(bytes.length)}</b></div>
        <div class="ds-row"><span>内容判定</span><b>${d.isText ? "文本" : "二进制"}（${esc(d.textReason)}）</b></div>
        ${d.headHex ? `<div class="ds-row"><span>魔数</span><code>${esc(d.headHex)}</code></div>` : ""}
        ${d.isText ? `<div class="ds-row"><span>编码</span><b>${esc(d.encoding)}</b></div>` : ""}
      </div>
      ${d.isText ? `<div class="ds-preview">${esc(d.text.slice(0, 600))}${d.text.length > 600 ? "<br>…" : ""}</div>` : ""}
      <div class="ds-sub">推荐操作</div>
      <div class="ds-ops">
        ${ops.map((o) => `<button class="btn btn-outlined btn-sm" data-op="${o.id}">${icon("arrow", 14)} ${esc(o.name)}</button>`).join("")}
      </div>
      <div class="ds-foot">
        ${back ? `<button class="btn btn-text btn-sm" data-ds="back">留在「${esc(back.name)}」</button>` : ""}
        <button class="btn btn-filled btn-sm" data-ds="close">关闭</button>
      </div>
    </div>`;
  mask.classList.add("open");
  mask.querySelector("[data-ds=close]")?.addEventListener("click", () => mask.classList.remove("open"));
  mask.querySelector("[data-ds=back]")?.addEventListener("click", () => mask.classList.remove("open"));
  mask.querySelectorAll("[data-op]").forEach((el) => el.addEventListener("click", () => {
    const id = el.dataset.op;
    const op = getOp(id);
    if (!op) return;
    const patch = op.kind === "file"
      ? { pendingFile: { name: file.name, type: file.type, bytes } }
      : { input: d.isText ? d.text : "" };
    if (op.kind !== "file" && !d.isText) { toast("这是二进制文件，请选一个文件类操作"); return; }
    state.opState.set(id, { ...(state.opState.get(id) || {}), ...patch });
    mask.classList.remove("open");
    go(`#/op/${id}`);
  }));
}

async function doSmartDecode() {
  const text = $("#smartInput").value;
  if (!text.trim()) { toast("先粘贴内容"); return; }
  const btn = $("#smartRun");
  btn.disabled = true;
  btn.innerHTML = `${icon("refresh", 16)} 求解中…`;
  const depth = +$("#smartDepth").value;
  const crib = $("#smartCrib").value.trim();
  try {
    const out = await autoSolve(text, { depth, crib, limit: 20 });
    smartResults = out.results;
    renderSmartReason(out);
    renderSmartResults();
    const n = smartResults.length;
    toast(n ? `得到 ${n} 个候选${out.flags.length ? `，命中 ${out.flags.length} 个 flag` : ""}` : "没有可信候选");
  } catch (e) {
    $("#smartReason").innerHTML = "";
    $("#smartResults").innerHTML = NORESULT(e.message, "求解过程出错");
  } finally {
    btn.disabled = false;
    btn.innerHTML = `${icon("play", 17)} 一键求解`;
  }
}

/* 推理面板：题型嗅探 + 推理说明 + 命中的 flag */
function renderSmartReason(out) {
  const box = $("#smartReason");
  if (!box) return;
  if (!out || (!out.reasons.length && !out.flags.length && !out.hints.length)) {
    box.innerHTML = "";
    return;
  }
  const hintChips = out.hints.slice(0, 4).map((h) =>
    `<span class="chip chip-accent">${esc(h.name)} ${(h.score * 100).toFixed(0)}%</span>`).join("");
  const flagRows = out.flags.slice(0, 4).map((f) =>
    `<div class="sr-flag">${icon("flag", 15)}<code>${esc(f)}</code>
      <button class="btn btn-text btn-sm" data-flag="${esc(f)}">${icon("copy", 13)} 复制</button></div>`).join("");
  box.innerHTML = `
    <div class="smart-reason">
      <div class="sr-row">
        ${icon("search", 17)}
        <div class="sr-body">
          <div class="sr-t">题型嗅探</div>
          <div class="sr-chips">${hintChips || `<span class="chip">无强编码特征</span>`}</div>
          ${out.peel && out.peel.length ? `<div class="sr-peel">${icon("arrow", 13)} 已自动脱壳：${out.peel.map((p) => `<b>${esc(p)}</b>`).join(" → ")}</div>` : ""}
        </div>
      </div>
      <div class="sr-row">
        ${icon("layers", 17)}
        <div class="sr-body">
          <div class="sr-t">推理</div>
          <ul class="sr-list">${out.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
        </div>
      </div>
      ${flagRows ? `<div class="sr-row is-flag">${icon("flag", 17)}<div class="sr-body"><div class="sr-t">命中 flag</div>${flagRows}</div></div>` : ""}
    </div>`;
  $$("#smartReason [data-flag]").forEach((el) =>
    el.addEventListener("click", () => copyText(el.dataset.flag)));
}

function renderSmartResults() {
  const box = $("#smartResults");
  $("#resultCount").textContent = `（${smartResults.length} 个候选，按可信度排序）`;
  if (!smartResults.length) { $("#resultCount").textContent = "（0 个候选）"; box.innerHTML = NORESULT(); return; }
  /* 默认只铺前 6 条：20 条候选会把「按分类进入」推到很下面 */
  const showAll = box.dataset.all === "1";
  const list = showAll ? smartResults : smartResults.slice(0, 6);
  const more = !showAll && smartResults.length > 6
    ? `<button class="btn btn-outlined btn-sm rl-more" id="rlMore">${icon("arrow", 14)} 展开其余 ${smartResults.length - 6} 条</button>`
    : "";
  box.innerHTML = list.map((r, i) => `
    <div class="result-card" data-i="${i}">
      <div class="rc-head">
        <div class="rc-path">${r.path.map((p, k) => `${k ? icon("chevron", 12) : ""}<b>${esc(p)}</b>`).join("")}</div>
        <span class="rc-score">${r.src ? `<span class="rc-src">${esc(r.src)}</span>` : ""}score ${r.score.toFixed(2)} · ${r.depth} 层</span>
      </div>
      <div class="rc-body">${esc(r.text.slice(0, 2600))}${r.text.length > 2600 ? "\n…" : ""}</div>
      <div class="rc-actions">
        <button class="btn btn-outlined btn-sm" data-act="copy" data-i="${i}">${icon("copy", 14)} 复制</button>
        <button class="btn btn-outlined btn-sm" data-act="toinput" data-i="${i}">${icon("arrow", 14)} 作为输入</button>
        <button class="btn btn-text btn-sm" data-act="open" data-i="${i}">打开操作页</button>
      </div>
    </div>`).join("") + more;

  $$("#smartResults [data-act]").forEach((el) => {
    const r = smartResults[+el.dataset.i];
    el.addEventListener("click", () => {
      if (el.dataset.act === "copy") copyText(r.text);
      else if (el.dataset.act === "toinput") { $("#smartInput").value = r.text; state.opState.set("__smart", { input: r.text }); window.scrollTo({ top: 0, behavior: "smooth" }); }
      else if (el.dataset.act === "open") {
        const lastOp = r.path.length ? allOps().find((o) => o.name === r.path[r.path.length - 1]) : null;
        const target = lastOp || getOp("auto-solve");
        if (target) { const s = state.opState.get(target.id) || {}; s.input = r.text; state.opState.set(target.id, s); go(`#/op/${target.id}`); }
      }
    });
  });
  $("#rlMore")?.addEventListener("click", () => { box.dataset.all = "1"; renderSmartResults(); });
}

/* ================= 分类页 ================= */
function renderCategory(catId) {
  const cat = catById(catId);
  const list = opsByCat(catId);
  const ws = $("#workspace");
  if (!cat) { ws.innerHTML = "未知分类"; return; }
  ws.innerHTML = `
    <div class="op-head">
      <div class="op-path"><a href="#/home">首页</a> ${icon("chevron", 12)} ${esc(cat.name)}</div>
      <h1 class="op-title">${icon(cat.icon, 26)} ${esc(cat.name)}</h1>
      <p class="op-desc">${list.length} 个操作。点任意一项进入操作台。</p>
    </div>
    <div class="cat-grid">
      ${list.map((op) => `
        <div class="cat-card" data-go="#/op/${op.id}">
          ${icon(cat.icon, 20)}
          <div class="cc-main">
            <div class="cc-name">${esc(op.name)}${op.tags?.includes("hot") ? ' <span class="chip chip-primary" style="height:18px;font-size:10px">Hot</span>' : ""}</div>
            <div class="cc-sub">${esc((op.desc || "").slice(0, 42))}</div>
          </div>
        </div>`).join("")}
    </div>`;
  $$(".cat-card", ws).forEach((el) => el.addEventListener("click", () => go(el.dataset.go)));
}

/* ================= 操作台 ================= */
function runBarHtml(op, dir, st) {
  const twoWay = op.encode && op.decode;
  return `<div class="run-bar">
    ${twoWay ? `<div class="dir-seg" id="dirSeg">
        <button data-dir="encode" class="${dir === "encode" ? "on" : ""}">编码</button>
        <button data-dir="decode" class="${dir === "decode" ? "on" : ""}">解码</button>
      </div>` : ""}
    <button class="btn btn-filled" id="runBtn">${icon("play", 17)} ${twoWay ? "执行" : "运行"}</button>
    ${op.kind === "file" ? "" : `<label style="display:flex;align-items:center;gap:6px;font-size:12px;color:var(--on-surface-var)">
      <input type="checkbox" id="batchChk" ${st.batch ? "checked" : ""}> 按行批量
    </label>`}
    <span class="run-status" id="runStatus"></span>
  </div>`;
}

function renderOp(op) {
  const ws = $("#workspace");
  const st = state.opState.get(op.id) || {};
  const dir = st.dir || op.defaultDir || (op.encode ? "encode" : op.decode ? "decode" : "run");
  const params = mergeParams(op, st.params || {});
  const cat = catById(op.cat);
  const isFile = op.kind === "file";
  const faved = state.favs.includes(op.id);

  ws.innerHTML = `
    <div class="op-page">
      <div class="op-path"><a href="#/home">首页</a> ${icon("chevron", 12)}
        <a href="#/cat/${op.cat}">${esc(cat?.name || "")}</a> ${icon("chevron", 12)} ${esc(op.name)}</div>
      <div class="op-head">
        <h1 class="op-title">${icon(cat?.icon || "tag", 26)} ${esc(op.name)}
          <button class="icon-btn btn-icon" id="favBtn" title="收藏" style="color:${faved ? "var(--primary)" : "var(--on-surface-var)"}">
            ${icon("star", 20)}
          </button>
        </h1>
        <p class="op-desc">${esc(op.desc || "")}</p>
        <div class="op-tags">
          <span class="chip chip-primary">${esc(cat?.name || "")}</span>
          ${(op.tags || []).map((t) => `<span class="chip">${esc(t)}</span>`).join("")}
          ${isFile ? `<span class="chip chip-accent">${icon("file", 13)} 文件操作</span>` : `<span class="chip">${icon("terminal", 13)} 文本操作</span>`}
        </div>
      </div>

      <div class="workbench">
        <div class="op-config">
          ${(op.params && op.params.length) || (!op.encode && !op.decode && !op.run && !isFile) ? `
          <div class="param-box">
            <div class="bt">参数</div>
            <div class="params" id="paramHost">${renderParams(op, params)}</div>
          </div>` : ""}
          ${isFile ? "" : runBarHtml(op, dir, st)}
        </div>

        <div class="op-data">
          ${isFile ? renderFilePanes(op, st) : `
          <div class="io-grid" data-droppable="1">
            <div class="io-pane">
              <div class="io-head"><span>输入</span>
                <div class="tools">
                  <span class="io-drop-tip" title="把文件拖到本页任意位置，文本会自动读入">${icon("upload", 13)} 可拖入文件</span>
                  <button class="icon-btn btn-icon" data-io="paste" title="粘贴">${icon("upload", 17)}</button>
                  <button class="icon-btn btn-icon" data-io="clear-in" title="清空">${icon("trash", 17)}</button>
                </div>
              </div>
              <textarea class="io-area" id="ioInput" spellcheck="false" placeholder="在此粘贴内容，或把 .txt / .bin / .log 等文件拖进来…">${esc(st.input || "")}</textarea>
              <div class="io-meta" id="inMeta"></div>
            </div>
            <div class="io-pane">
              <div class="io-head"><span>输出</span>
                <div class="tools">
                  <button class="icon-btn btn-icon" data-io="copy" title="复制">${icon("copy", 17)}</button>
                  <button class="icon-btn btn-icon" data-io="dl" title="下载">${icon("download", 17)}</button>
                  <button class="icon-btn btn-icon" data-io="toinput" title="作为输入">${icon("arrow", 17)}</button>
                  <button class="icon-btn btn-icon" data-io="chain" title="继续一把梭">${icon("bolt", 17)}</button>
                </div>
              </div>
              <div class="io-area" id="ioOutput" readonly></div>
              <div class="io-meta" id="outMeta"></div>
              <div class="files-out" id="filesOut"></div>
              <div class="result-html" id="htmlOut"></div>
            </div>
          </div>`}
        </div>
      </div>
    </div>`;

  $("#favBtn").addEventListener("click", () => {
    toggleFav(op.id);
    $("#favBtn").style.color = state.favs.includes(op.id) ? "var(--primary)" : "var(--on-surface-var)";
    toast(state.favs.includes(op.id) ? "已收藏" : "已取消收藏");
  });

  bindParams(op, params);

  if (op.encode && op.decode) {
    $$("#dirSeg button").forEach((b) => b.addEventListener("click", () => {
      $$("#dirSeg button").forEach((x) => x.classList.remove("on"));
      b.classList.add("on");
      const s = state.opState.get(op.id) || {};
      s.dir = b.dataset.dir;
      state.opState.set(op.id, s);
      $("#runBtn").innerHTML = `${icon("play", 17)} 执行`;
    }));
  }

  $("#batchChk")?.addEventListener("change", (e) => {
    const s = state.opState.get(op.id) || {};
    s.batch = e.target.checked;
    state.opState.set(op.id, s);
  });

  $("#runBtn").addEventListener("click", () => execOp(op));

  if (isFile) bindFilePanes(op);

  $$("[data-io]").forEach((b) => b.addEventListener("click", async () => {
    const act = b.dataset.io;
    if (act === "copy") copyText($("#ioOutput").textContent);
    else if (act === "dl") downloadText(`${op.id}_output.txt`, $("#ioOutput").textContent);
    else if (act === "clear-in") { $("#ioInput").value = ""; updateMeta(); }
    else if (act === "paste") {
      try { $("#ioInput").value = await navigator.clipboard.readText(); updateMeta(); } catch { toast("浏览器拒绝读取剪贴板，请手动粘贴"); }
    } else if (act === "toinput") {
      $("#ioInput").value = $("#ioOutput").textContent;
      updateMeta();
    } else if (act === "chain") {
      state.opState.set("__smart", { input: $("#ioOutput").textContent });
      smartResults = [];
      go("#/home");
    }
  }));

  const ta = $("#ioInput");
  if (ta) {
    ta.addEventListener("input", () => {
      const s = state.opState.get(op.id) || {};
      s.input = ta.value;
      state.opState.set(op.id, s);
      updateMeta();
    });
    updateMeta();
  }

  // 拖拽 / 首页跳转时携带的待处理文件
  if (st.pendingFile) {
    // 必须先取出到局部变量：st 与 state 里的对象是同一个引用，
    // 直接 delete 会让 setTimeout 闭包读到 undefined。
    const pending = st.pendingFile;
    const s = state.opState.get(op.id) || {};
    s.pendingFile = undefined;
    delete s.pendingFile;
    state.opState.set(op.id, s);
    setTimeout(() => attachFile(op, 1, pending), 0);
  }
}

function updateMeta() {
  const ta = $("#ioInput");
  const out = $("#ioOutput");
  if (ta) $("#inMeta").textContent = `${ta.value.length} 字符 · ${new TextEncoder().encode(ta.value).length} 字节`;
  if (out) $("#outMeta").textContent = out.textContent ? `${out.textContent.length} 字符` : "";
}

function renderParams(op, params) {
  if (!op.params || !op.params.length) return "";
  return op.params.map((d) => {
    const v = params[d.key];
    if (d.type === "bool") {
      return `<div class="param param-check"><input type="checkbox" id="p_${d.key}" ${v ? "checked" : ""}><label for="p_${d.key}">${esc(d.label)}</label></div>`;
    }
    if (d.type === "select") {
      return `<div class="param"><label for="p_${d.key}">${esc(d.label)}</label>
        <select id="p_${d.key}">${d.options.map((o) => `<option value="${esc(o.value)}" ${String(v) === String(o.value) ? "selected" : ""}>${esc(o.label)}</option>`).join("")}</select></div>`;
    }
    if (d.type === "textarea") {
      return `<div class="param wide"><label for="p_${d.key}">${esc(d.label)}</label>
        <textarea id="p_${d.key}" placeholder="${esc(d.placeholder || "")}">${esc(v ?? "")}</textarea></div>`;
    }
    const type = d.type === "number" ? "number" : "text";
    return `<div class="param"><label for="p_${d.key}">${esc(d.label)}</label>
      <input type="${type}" id="p_${d.key}" value="${esc(v ?? "")}" placeholder="${esc(d.placeholder || "")}"></div>`;
  }).join("");
}

function collectParams(op) {
  const p = {};
  for (const d of op.params || []) {
    const el = $(`#p_${d.key}`);
    if (!el) continue;
    if (d.type === "bool") p[d.key] = el.checked;
    else if (d.type === "number") p[d.key] = el.value === "" ? "" : Number(el.value);
    else p[d.key] = el.value;
  }
  return mergeParams(op, p);
}

function bindParams(op, params) {
  for (const d of op.params || []) {
    const el = $(`#p_${d.key}`);
    if (!el) continue;
    el.addEventListener("input", () => {
      const s = state.opState.get(op.id) || {};
      const cur = collectParams(op);
      s.params = cur;
      state.opState.set(op.id, s);
    });
    el.addEventListener("change", () => {
      const s = state.opState.get(op.id) || {};
      s.params = collectParams(op);
      state.opState.set(op.id, s);
    });
  }
}

function renderFilePanes(op, st) {
  const need2 = (op.fileCount || 1) === 2;
  return `
    <div class="addons">
      <div class="file-row">
        ${dropZoneHtml(1, "投放文件 / 点击选择")}
        ${need2 ? dropZoneHtml(2, "第二张图（对比用）") : ""}
      </div>
      ${runBarHtml(op, "file", st)}
      <div class="io-grid single">
        <div class="io-pane">
          <div class="io-head"><span>分析输出</span>
            <div class="tools">
              <button class="icon-btn btn-icon" data-io="copy" title="复制">${icon("copy", 17)}</button>
              <button class="icon-btn btn-icon" data-io="dl" title="下载文本">${icon("download", 17)}</button>
            </div>
          </div>
          <div class="io-area" id="ioOutput" readonly style="min-height:300px;max-height:56vh"></div>
          <div class="io-meta" id="outMeta"></div>
          <div class="files-out" id="filesOut"></div>
          <div class="result-html" id="htmlOut"></div>
        </div>
      </div>
    </div>`;
}

function dropZoneHtml(idx, text) {
  return `<div class="drop" id="drop${idx}" data-idx="${idx}">
    <input type="file" id="file${idx}" hidden>
    ${icon("upload", 22)}
    <div>${text}</div>
    <div class="fsize">支持拖拽 · 不上传</div>
  </div>`;
}

function bindFilePanes(op) {
  for (const idx of [1, 2]) {
    const drop = $(`#drop${idx}`);
    if (!drop) continue;
    const fi = $(`#file${idx}`);
    drop.addEventListener("click", () => fi.click());
    fi.addEventListener("change", () => { if (fi.files[0]) attachFile(op, idx, fi.files[0]); });
    ["dragover", "dragenter"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
    ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
    drop.addEventListener("drop", (e) => {
      e.preventDefault();
      e.stopPropagation();
      hideGlobalDrop();
      const f = e.dataTransfer.files[0];
      if (!f) return;
      // 第二格有明确语义（对比图），直接放进去；第一格走统一分派，好带上类型建议
      if (idx === 2) attachFile(op, 2, f);
      else handleDroppedFiles([f]);
    });
    const cur = state.files.get(op.id)?.[idx === 1 ? "f1" : "f2"];
    if (cur) paintDrop(idx, cur);
  }

  // 整页也能投：用户往往把文件拖到大标题或输出框附近，不应该没反应
  const area = $(".op-data");
  if (area) {
    ["dragover", "dragenter"].forEach((ev) => area.addEventListener(ev, (e) => {
      if (![...(e.dataTransfer?.types || [])].includes("Files")) return;
      e.preventDefault();
      area.classList.add("drop-target");
    }));
    ["dragleave", "drop"].forEach((ev) => area.addEventListener(ev, () => area.classList.remove("drop-target")));
    area.addEventListener("drop", (e) => {
      if (![...(e.dataTransfer?.types || [])].includes("Files")) return;
      e.preventDefault();
      e.stopPropagation();
      hideGlobalDrop();
      const f = e.dataTransfer.files[0];
      if (f) handleDroppedFiles([f]);
    });
  }
}

function paintDrop(idx, f) {
  const drop = $(`#drop${idx}`);
  if (!drop) return;
  // 保住 type=file 的 input（连同它的 change 监听），只换可见内容，
  // 否则「点击更换」会点到一个已被 innerHTML 销毁的旧 input 上。
  const input = drop.querySelector('input[type="file"]');
  drop.classList.add("has-file");
  drop.innerHTML = `${icon("file", 20)}
    <div class="fname">${esc(f.name || "已载入")}</div>
    <div class="fsize">${fmtSize(f.bytes ? f.bytes.length : f.size || 0)} · 点击更换</div>`;
  if (input) drop.append(input);
}

async function attachFile(op, idx, f) {
  const bytes = f.bytes instanceof Uint8Array ? f.bytes : await readFileBytes(f);
  const rec = state.files.get(op.id) || {};
  const obj = { name: f.name, type: f.type || "", bytes };
  if (idx === 1) rec.f1 = obj; else rec.f2 = obj;
  state.files.set(op.id, rec);
  paintDrop(idx, obj);
  toast(`已载入 ${f.name}`);

  // 一键解题链：投放即开跑，省掉再点一次「运行」
  if (op.autoRun && idx === 1) {
    const s = state.opState.get(op.id) || {};
    const now = performance.now();
    if (!s.__autorunAt || now - s.__autorunAt > 500) {
      s.__autorunAt = now;
      state.opState.set(op.id, s);
      setTimeout(() => {
        const b = $("#runBtn");
        if (b && !b.disabled) b.click();
      }, 80);
    }
  }
}

async function execOp(op) {
  const status = $("#runStatus");
  const btn = $("#runBtn");
  const s = state.opState.get(op.id) || {};
  const params = collectParams(op);
  s.params = params;
  state.opState.set(op.id, s);

  btn.disabled = true;
  status.className = "run-status";
  status.textContent = "运行中…";

  try {
    let res;
    if (op.kind === "file") {
      const rec = state.files.get(op.id);
      if (!rec?.f1) {
        status.className = "run-status err";
        status.textContent = "请先选择文件";
        btn.disabled = false;
        return;
      }
      const ctx = { name: rec.f1.name, type: rec.f1.type, size: rec.f1.bytes.length, file2: rec.f2?.bytes, name2: rec.f2?.name };
      res = await runOp(op, "file", rec.f1.bytes, params, ctx);
    } else {
      const input = $("#ioInput").value;
      s.input = input;
      if ($("#batchChk")?.checked) {
        const lines = input.split(/\r?\n/);
        const out = [];
        for (const line of lines) {
          if (!line.trim()) { out.push(""); continue; }
          try { const r = await runOp(op, s.dir || op.defaultDir || "run", line, params); out.push(r.text.replace(/\n+$/, "")); }
          catch (e) { out.push(`[错误] ${e.message}`); }
        }
        res = { text: out.join("\n"), files: [] };
      } else {
        res = await runOp(op, s.dir || op.defaultDir || "run", input, params);
      }
    }

    const out = $("#ioOutput");
    out.textContent = res.text || "（无文本输出）";
    $("#filesOut").innerHTML = "";
    $("#htmlOut").innerHTML = res.html || "";

    if (res.files && res.files.length) {
      const host = $("#filesOut");
      res.files.forEach((f) => {
        let bytes = f.bytes;
        if (!bytes && f.dataUrl) {
          const b64 = f.dataUrl.split(",")[1] || "";
          const bin = atob(b64);
          bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
        }
        if (!bytes) return;
        const isImg = /^image\//.test(f.mime || "") || /\.(png|jpe?g|gif|bmp|webp)$/i.test(f.name || "");
        const url = URL.createObjectURL(new Blob([bytes], { type: f.mime || "application/octet-stream" }));
        const chip = document.createElement("div");
        chip.className = "file-chip";
        chip.innerHTML = `${icon("file", 15)}<span class="nm">${esc(f.name || "output.bin")}</span><span class="muted">${fmtSize(bytes.length)}</span>
          <a href="${url}" download="${esc(f.name || "output.bin")}">${icon("download", 14)} 下载</a>`;
        host.appendChild(chip);
        if (isImg && host.dataset.shown !== "1") {
          host.dataset.shown = "1";
          const img = document.createElement("img");
          img.className = "out-img";
          img.src = url;
          host.appendChild(img);
        }
      });
      host.dataset.shown = "";
    }

    status.className = "run-status ok";
    status.textContent = `完成 ${res.ms ? `· ${res.ms.toFixed(0)} ms` : ""}`;
    updateMeta();
  } catch (e) {
    status.className = "run-status err";
    status.textContent = "错误";
    $("#ioOutput").textContent = "运行出错：\n" + (e && e.stack ? e.stack : String(e));
    console.error(e);
  } finally {
    btn.disabled = false;
  }
}

/* ================= 脚本库 ================= */
function renderScripts() {
  const ws = $("#workspace");
  const st = state.opState.get("__scripts") || { q: "", g: "all" };
  const sm = scriptStats();
  ws.innerHTML = `
    <div class="op-head">
      <div class="op-path"><a href="#/home">首页</a> ${icon("chevron", 12)} 脚本库</div>
      <h1 class="op-title">${icon("braces", 26)} 桌面脚本库 · Misc</h1>
      <p class="op-desc">来源 <span class="mono">${esc(SCRIPT_ROOT)}</span>，共 ${sm.total} 个脚本：其中 <b>${sm.native}</b> 项能力已内置成浏览器原生操作（不用装 Python，拖文件即可），剩余 ${sm.manual} 项依赖第三方库或本地文件属性，仍需本地运行。</p>
    </div>
    <div class="tool-head">
      <input type="text" id="scQ" placeholder="搜索脚本 / 用途 / 关键词…" value="${esc(st.q || "")}">
      <div class="group-tabs" id="scTabs">
        ${SCRIPT_GROUPS.map((g) => `<button data-g="${g.id}" class="${st.g === g.id ? "on" : ""}">${g.name}</button>`).join("")}
      </div>
    </div>
    <div id="scList"></div>`;

  const paint = () => {
    const q = $("#scQ").value.trim();
    const g = $("#scTabs .on")?.dataset.g || "all";
    const list = searchScripts(q, g);
    $("#scList").innerHTML = list.length ? `
      <table class="tool-table sc-table">
        <thead><tr><th style="width:20%">脚本</th><th style="width:30%">解决的问题</th><th style="width:26%">运行 / 要点</th><th style="width:16%">本工具</th></tr></thead>
        <tbody>${list.map((s) => {
          const full = `${SCRIPT_ROOT}\\${s.path}`;
          const cmd = `python "${full}"`;
          const op = s.op ? getOp(s.op) : null;
          return `<tr>
            <td>
              <div class="tool-name">${esc(s.name)}</div>
              <div class="sc-badge ${s.native ? "is-native" : "is-manual"}">${s.native ? "已内置" : "需本地运行"}</div>
            </td>
            <td>${esc(s.desc)}<div class="tool-tip">${icon("info", 12)} ${esc(s.key)}</div></td>
            <td>
              <div class="sc-cmd">${esc(cmd.replace(SCRIPT_ROOT + "\\", ""))}</div>
              <button class="btn btn-text btn-sm" data-copy="${esc(cmd)}">复制命令</button>
              <button class="btn btn-text btn-sm" data-copy="${esc(full)}">复制路径</button>
            </td>
            <td>${op
              ? `<button class="btn btn-tonal btn-sm" data-op="${esc(op.id)}">${icon("arrow", 13)} ${esc(op.name)}</button>`
              : `<span class="sc-none">暂无原生替代</span>`}</td>
          </tr>`;
        }).join("")}</tbody>
      </table>` : `<div class="card muted">没有匹配项。</div>`;
    $$("[data-copy]").forEach((b) => b.addEventListener("click", () => copyText(b.dataset.copy)));
    $$("[data-op]", $("#scList")).forEach((b) => b.addEventListener("click", () => go(`#/op/${b.dataset.op}`)));
    state.opState.set("__scripts", { q, g });
  };

  $("#scQ").addEventListener("input", paint);
  $$("#scTabs button").forEach((b) => b.addEventListener("click", () => {
    $$("#scTabs button").forEach((x) => x.classList.remove("on"));
    b.classList.add("on");
    paint();
  }));
  paint();
}

/* ================= 工具索引 ================= */
/* ================= 一键解题 · 全方向 ================= */
function renderOneStep() {
  const ws = $("#workspace");
  const dirs = oneDirs();
  ws.innerHTML = `
    <div class="op-head">
      <div class="op-path"><a href="#/home">首页</a> ${icon("chevron", 12)} 一键解题</div>
      <h1 class="op-title">${icon("sparkles", 26)} 一键解题 · 全方向</h1>
      <p class="op-desc">把文件拖进投放框，自动认出类型并跳到对应方向，跑完整条检测链后给出按可信度排序的结论。也可以先点方向卡片，进入后拖入文件即自动开跑（无需再点运行）。</p>
      <div class="op-tags">
        <span class="chip chip-primary">${icon("bolt", 13)} 每方向一条链</span>
        <span class="chip">条件步：只跑该类型有意义的那几步</span>
        <span class="chip">判决层：先给结论，再展开原始输出</span>
      </div>
    </div>

    <div class="os-hub">
      <div class="drop os-drop" id="osDrop">
        <input type="file" id="osFile" hidden>
        ${icon("upload", 24)}
        <div>把任意文件拖到这里 · 自动判断方向</div>
        <div class="fsize">图片 / 压缩包 / 流量 / 日志 / 音频 / 文档 / 未知二进制 · 纯本机解析</div>
      </div>
      <div class="os-hub-side">
        <div class="os-hub-t">${icon("terminal", 15)} 文本类题目</div>
        <p>粘贴密文走文本一键：无密钥求解 → 零宽 / 空白 → 乱码还原 → Base64→压缩 → 中文花式编码（按字符集自动启用）。</p>
        <button class="btn btn-filled btn-sm" data-go="#/op/one-text">${icon("play", 14)} 打开文本一键</button>
        <div class="os-hub-t">${icon("bolt", 15)} 不知道是什么</div>
        <p>万能一键：先按魔数判类型，再自动选用对应方向的链，等价于「拖进来就出结论」。</p>
        <button class="btn btn-outlined btn-sm" data-go="#/op/one-auto">${icon("arrow", 14)} 万能一键</button>
      </div>
    </div>

    <div class="section-title">按方向进入（拖入文件后自动执行）</div>
    <div class="cat-grid">
      ${dirs.map((d) => `
        <div class="cat-card os-card" data-go="#/op/${d.id}">
          ${icon(d.icon, 20)}
          <div class="cc-main">
            <div class="cc-name">${esc(d.name)}</div>
            <div class="cc-sub">${esc(d.accept)} · ${esc(String(d.desc || "").slice(0, 40))}</div>
          </div>
        </div>`).join("")}
    </div>

    <div class="card os-tip">
      <div class="os-tip-t">${icon("info", 16)} 一键链怎么跑</div>
      <ol>
        <li>识别类型（魔数 + 扩展名），只启用该类型有意义的步骤。例如 ZIP 才跑「中央目录重建」，确认为加密才跑「掩码爆破」。</li>
        <li>逐步复用已注册的单点操作，结果与手工逐个点开完全一致，不会出现两套实现漂移。</li>
        <li>每步输出先过判决层：抽 <code>flag{...}</code>、凭据字段、「命中 / 疑似 / 隐藏」类线索，按可信度排序。</li>
        <li>导出的文件（帧、雕刻件、HTTP 对象）会作为附件列在结果下方，可直接下载。</li>
        <li>结论不理想时，点任一「完成」行对应的操作页核对完整输出，不要盲信摘要。</li>
      </ol>
    </div>`;

  $$("[data-go]", ws).forEach((el) => el.addEventListener("click", (e) => {
    if (e.target.closest("#osDrop")) return;
    go(el.dataset.go);
  }));

  const drop = $("#osDrop");
  const fi = $("#osFile");
  drop.addEventListener("click", () => fi.click());
  fi.addEventListener("change", () => { if (fi.files[0]) openOneStepWith(fi.files[0]); });
  ["dragover", "dragenter"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, () => drop.classList.remove("over")));
  drop.addEventListener("drop", (e) => {
    e.preventDefault();
    e.stopPropagation();
    hideGlobalDrop();
    const f = e.dataTransfer?.files?.[0];
    if (f) openOneStepWith(f);
  });
}

/** 从「一键解题」页投放：判类型 → 带文件跳到对应方向 → 自动执行 */
async function openOneStepWith(file) {
  let bytes;
  try { bytes = await readFileBytes(file); }
  catch (e) { toast(`读取失败：${e.message}`); return; }
  const r = routeFile(bytes, file.name);
  if (r.dir === "one-text") {
    const d = detectFile(bytes, file.name);
    const c = clampText(d.text);
    const s = state.opState.get("one-text") || {};
    s.input = c.text;
    s.params = { ...(s.params || {}), crib: "flag" };
    state.opState.set("one-text", s);
    go("#/op/one-text");
    setTimeout(() => { const b = $("#runBtn"); if (b && !b.disabled) b.click(); }, 140);
    toast(`识别为文本（${r.label}）→ 文本一键链`);
    return;
  }
  if (r.dir === "one-auto") {
    go("#/op/one-auto");
    return;
  }
  const s = state.opState.get(r.dir) || {};
  s.pendingFile = { name: file.name, type: file.type || "", bytes };
  state.opState.set(r.dir, s);
  go("#/op/" + r.dir);
  toast(`识别为「${r.label}」→ ${dirMeta(r.dir)?.name || r.dir}`);
}

function renderTools() {
  const ws = $("#workspace");
  const st = state.opState.get("__tools") || { q: "", cat: "all" };
  ws.innerHTML = `
    <div class="op-head">
      <div class="op-path"><a href="#/home">首页</a> ${icon("chevron", 12)} 本地工具索引</div>
      <h1 class="op-title">${icon("tools", 26)} 本地工具索引</h1>
      <p class="op-desc">目录根：<span class="mono">${esc(TOOL_ROOT)}</span>（${TOOLS.length} 个工具）。这里记录每个工具的用途、使用要点，以及本工具里对应的替代操作。</p>
    </div>
    <div class="tool-head">
      <input type="text" id="toolQ" placeholder="搜索工具 / 用途 / 路径…" value="${esc(st.q || "")}">
      <div class="group-tabs" id="toolTabs">
        ${TOOL_GROUPS.map((g) => `<button data-cat="${g.id}" class="${st.cat === g.id ? "on" : ""}">${g.name}</button>`).join("")}
      </div>
    </div>
    <div id="toolList"></div>`;
  const paint = () => {
    const q = $("#toolQ").value.trim();
    const cat = $("#toolTabs .on")?.dataset.cat || "all";
    const list = searchTools(q, cat);
    $("#toolList").innerHTML = list.length ? `
      <table class="tool-table">
        <thead><tr><th style="width:22%">工具</th><th style="width:26%">位置</th><th>用途 / 要点</th><th style="width:18%">本工具替代</th></tr></thead>
        <tbody>${list.map((t) => `
          <tr>
            <td><div class="tool-name">${esc(t.name)}</div></td>
            <td><div class="tool-path">${esc(t.path)}<br><button class="btn btn-text btn-sm" data-copy="${esc(TOOL_ROOT + "\\" + t.path)}">复制路径</button></div></td>
            <td>${esc(t.desc)}<div class="tool-tip">${icon("info", 12)} ${esc(t.tip)}</div></td>
            <td><div class="tool-op">${esc(t.op)}</div></td>
          </tr>`).join("")}</tbody>
      </table>` : `<div class="card muted">没有匹配项。</div>`;
    $$("[data-copy]").forEach((b) => b.addEventListener("click", () => copyText(b.dataset.copy)));
    state.opState.set("__tools", { q, cat });
  };
  $("#toolQ").addEventListener("input", paint);
  $$("#toolTabs button").forEach((b) => b.addEventListener("click", () => {
    $$("#toolTabs button").forEach((x) => x.classList.remove("on"));
    b.classList.add("on");
    paint();
  }));
  paint();
}

/* ================= 手册 ================= */
function renderKB() {
  const ws = $("#workspace");
  ws.innerHTML = `
    <div class="op-head">
      <div class="op-path"><a href="#/home">首页</a> ${icon("chevron", 12)} 套路手册</div>
      <h1 class="op-title">${icon("book", 26)} 套路手册</h1>
      <p class="op-desc">按题面特征组织的处置流程，来自实际 WP 复盘。点开卡片看步骤，末尾按钮直达对应操作。</p>
    </div>
    <div class="kb-list">
      ${KB.map((k, i) => `
        <div class="kb-card" data-k="${i}">
          <div class="kb-head">
            ${icon("chevron", 18)}
            <span class="kb-title">${esc(k.title)}</span>
            <span class="chip chip-primary">${esc(k.tag)}</span>
          </div>
          <div class="kb-body">
            <div class="kb-scene">${esc(k.scene)}</div>
            <ol class="kb-steps">${k.steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>
            <div class="kb-ops">
              ${k.ops.map((id) => { const op = getOp(id); return op ? `<button class="btn btn-tonal btn-sm" data-op="${id}">${icon("arrow", 14)} ${esc(op.name)}</button>` : `<span class="chip">${esc(id)}</span>`; }).join("")}
            </div>
            ${k.pitfall ? `<div class="kb-pit">${icon("info", 13)} 易错：${esc(k.pitfall)}</div>` : ""}
          </div>
        </div>`).join("")}
    </div>`;
  $$(".kb-head").forEach((h) => h.addEventListener("click", () => h.parentElement.classList.toggle("open")));
  $$("[data-op]", ws).forEach((b) => b.addEventListener("click", () => go(`#/op/${b.dataset.op}`)));
}

/* ================= 关于 ================= */
function openAbout() {
  let mask = $("#aboutMask");
  if (!mask) {
    mask = document.createElement("div");
    mask.id = "aboutMask";
    mask.className = "modal-mask";
    document.body.appendChild(mask);
    mask.addEventListener("click", (e) => { if (e.target === mask) mask.classList.remove("open"); });
  }
  const st = stats();
  mask.innerHTML = `
    <div class="modal">
      <h2>杂货铺 · EBMisc</h2>
      <p>通用杂项工具箱 · 作者 <b>圆肖</b>。操作台布局参考「码小妹 EBCrypto」的声明式注册表设计，功能面按 CTF Misc 方向重写。</p>
      <p>${st.ops} 个注册操作 / ${st.cats} 个分类：Base 与传输编码、花式编码、中文编码、进制字符集、图片/音频/文档隐写、文件结构与压缩、流量取证、日志、内存与 Windows 取证、序列化、口令、沙箱速查。</p>
      <p>全部在浏览器本地运行：文件不上传、请求不外发。需要 WASM 的能力（steghide、zxing 扫码）请通过本地 HTTP 服务打开本页（双击 <span class="mono">Start-Windows.bat</span>）。</p>
      <p class="mono" style="font-size:12px">第三方组件：zxing-wasm（MIT）、steghide 0.5.1（GPL，见 public/wasm/steghide/COPYING.txt）。</p>
      <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px">
        <button class="btn btn-outlined" id="aboutTools">本地工具索引</button>
        <button class="btn btn-filled" id="aboutClose">知道了</button>
      </div>
    </div>`;
  mask.classList.add("open");
  $("#aboutClose").addEventListener("click", () => mask.classList.remove("open"));
  $("#aboutTools").addEventListener("click", () => { mask.classList.remove("open"); go("#/tools"); });
}

/* ================= 启动 ================= */
function boot() {
  initTopbar();
  initGlobalDrop(handleDroppedFiles);
  window.addEventListener("hashchange", route);
  if (!location.hash) location.hash = "#/home";
  route();
  console.log("[EBMisc] ops:", allOps().length, "cats:", CATEGORIES.length);
}

boot();
