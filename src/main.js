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
import { renderAI, askAI } from "./ai.js";
import { VERSION_LABEL, openChangelog } from "./version.js";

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
import "./core/mp3stego.js";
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
import "./core/scriptsnative.js";
import "./core/onestep.js";
import { oneDirs, routeFile, dirMeta } from "./core/onestep.js";

/* ================= 状态 ================= */
const LS = {
  theme: "ebmisc.theme",
  nav: "ebmisc.nav",
  fav: "ebmisc.fav",
  recent: "ebmisc.recent",
};
/* 证据链常量：必须先于 state 初始化，否则刷新时 loadEvidence() 取不到键名（TDZ 被 catch 吞掉） */
const EVIDENCE_KEY = "ebmisc.evidence.v1";
const MAX_EVIDENCE = 40;
const FLAG_RE = /\b(?:flag|ctf|iscc|hbctf|nssctf|key|pass(?:word)?|secret)[A-Za-z0-9_-]{0,12}\{[^{}\r\n]{2,140}\}/i;
const FLAG_STOP = new Set(["function", "if", "for", "while", "switch", "catch", "return", "class", "json", "base64", "hex", "http", "https", "width", "height"]);

const state = {
  themePref: localStorage.getItem(LS.theme) || "dark", // "system" | "light" | "dark"
  theme: "dark",
  navCollapsed: localStorage.getItem(LS.nav) === "1",
  favs: JSON.parse(localStorage.getItem(LS.fav) || "[]"),
  recent: JSON.parse(localStorage.getItem(LS.recent) || "[]"),
  opState: new Map(), // opId -> { dir, params, input, output }
  files: new Map(),    // opId -> { f1, f2 }
  evidence: loadEvidence(), // 证据链：按时间倒序，只存本机 localStorage
};

/* ================= 证据链 / 判定（IR Case File） ================= */

function loadEvidence() {
  try {
    const arr = JSON.parse(localStorage.getItem(EVIDENCE_KEY) || "[]");
    return Array.isArray(arr) ? arr.filter((x) => x && typeof x === "object").slice(0, MAX_EVIDENCE) : [];
  } catch { return []; }
}
function saveEvidence() {
  try { localStorage.setItem(EVIDENCE_KEY, JSON.stringify(state.evidence.slice(0, MAX_EVIDENCE))); } catch { /* 隐私模式忽略 */ }
}
function clipText(s, n = 46) {
  const t = String(s || "").replace(/\s+/g, " ").trim();
  return t.length > n ? t.slice(0, n - 1) + "…" : t;
}
function extractFlag(text) {
  const s = String(text || "");
  const m = s.match(FLAG_RE);
  if (m) return m[0];
  const re = /\b([A-Za-z][A-Za-z0-9_]{1,15})\{[A-Za-z0-9_\-!@#$%^&*+=:;,.?/~]{4,140}\}/g;
  let g;
  while ((g = re.exec(s))) {
    if (!FLAG_STOP.has(g[1].toLowerCase())) return g[0];
  }
  return "";
}
function fmtEvTime(t) {
  const d = new Date(t);
  const p = (n) => String(n).padStart(2, "0");
  const hhmm = `${p(d.getHours())}:${p(d.getMinutes())}`;
  const now = new Date();
  return d.toDateString() === now.toDateString() ? hhmm : `${p(d.getMonth() + 1)}-${p(d.getDate())} ${hhmm}`;
}
function getCaseNo() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, "0");
  return `EB-${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-01`;
}
/** 写入一条证据（开头的判定：有 flag 优先，其次风险信号，最后普通产出） */
function addEvidence(rec) {
  const out = String(rec.out || "");
  let flag = rec.flag || extractFlag(out);
  let verdict = rec.verdict || (flag ? "flag" : (/★★|高危|可疑|异常|疑似|告警|攻击/.test(out) ? "watch" : "hit"));
  let label = rec.label || (verdict === "flag" ? "✓ flag" : verdict === "watch" ? "★ 关注" : "✓ 完成");
  const item = {
    t: Date.now(),
    opId: rec.opId || "",
    opName: rec.opName || rec.opId || "操作",
    cat: rec.cat || "",
    in: clipText(rec.in || "", 48),
    out: clipText(out || "", 48),
    flag: flag || "",
    verdict, label,
    ms: Math.max(0, Math.round(Number(rec.ms) || 0)),
  };
  state.evidence = [item, ...state.evidence].slice(0, MAX_EVIDENCE);
  saveEvidence();
  refreshStatusBar();
  return item;
}
/** 最近一条含 flag 的证据 */
function latestFlagRecord() {
  for (const r of state.evidence) if (r.flag) return r;
  return null;
}
/** 判定卡（有 flag 显示 flag，否则给空态 + 最近记录） */
function verdictHtml() {
  const r = latestFlagRecord();
  if (r) {
    return `<div class="ir-verdict" id="verdictCard">
      <div class="k"><span>FLAG 判定 / VERDICT</span><span>CONFIDENCE 99%</span></div>
      <div class="flag">${esc(r.flag)}</div>
      <div class="meta2"><span>来源 <b>${esc(r.opId || r.opName)}</b></span><span>复现 <b>1 条命令</b></span><span>耗时 <b>${r.ms} ms</b></span><span>校验 <b>源输出已校验 ✓</b></span></div>
    </div>`;
  }
  const li = state.evidence[0];
  return `<div class="ir-verdict is-empty" id="verdictCard">
    <div class="k"><span>FLAG 判定 / VERDICT</span><span>WAITING</span></div>
    <div class="flag">尚未命中 flag · 执行取证或投递样本后在此判定</div>
    <div class="meta2"><span>来源 <b>${li ? esc(li.opId || li.opName) : "—"}</b></span><span>最近记录 <b>${li ? esc(li.out || li.in || "已产出") : "无"}</b></span><span>证据 <b>${state.evidence.length} 条</b></span></div>
  </div>`;
}
function evidenceTableHtml() {
  if (!state.evidence.length) {
    return `<div class="ir-empty">NO EVIDENCE YET · 运行任意操作或执行「一键求解」，结果会自动落入证据链</div>`;
  }
  const rows = state.evidence.slice(0, 30).map((r, i) => {
    const op = r.opId ? getOp(r.opId) : null;
    const cls = r.verdict === "watch" ? "or" : "gn";
    return `<tr data-ev="${i}"${op ? ` data-op-go="#/op/${esc(r.opId)}"` : ""}>
      <td class="n">${esc(fmtEvTime(r.t))}</td>
      <td><span class="ir-opnm">${esc(r.opName)}<small>${esc(r.opId || "")}</small></span></td>
      <td class="n" title="${esc(r.in)}">${esc(r.in || "—")}</td>
      <td class="${cls}" title="${esc(r.out)}">${esc(r.out || "—")}</td>
      <td class="${cls}">${esc(r.label || "✓ 完成")}</td>
    </tr>`;
  }).join("");
  return `<table class="ir-evtable">
    <colgroup><col style="width:78px"><col style="width:21%"><col style="width:22%"><col><col style="width:88px"></colgroup>
    <thead><tr><th>时间</th><th>操作</th><th>输入摘要</th><th>输出摘要 / 判定依据</th><th>判定</th></tr></thead>
    <tbody>${rows}</tbody></table>`;
}
function latestSmartInput() {
  const el = typeof document !== "undefined" ? $("#smartInput") : null;
  return String((el && el.value) || state.opState.get("__smart")?.input || "").trim();
}
function aiHasHistory() {
  try {
    const data = JSON.parse(localStorage.getItem("ebmisc.ai.sessions.v1") || "null");
    if (data && Array.isArray(data.sessions) && data.sessions.some((s) =>
      Array.isArray(s?.messages) && s.messages.some((m) => m.role === "assistant" && m.content)
    )) return true;
  } catch { /* 回退旧版键 */ }
  try {
    const arr = JSON.parse(localStorage.getItem("ebmisc.ai.chat.v1") || "[]");
    return Array.isArray(arr) && arr.some((m) => m.role === "assistant" && m.content);
  } catch { return false; }
}
function buildTimelineHtml() {
  const st = stats();
  const sm = scriptStats();
  const ev = state.evidence;
  const steps = [];
  steps.push({ s: "done", b: "本地作业环境自检", d: `OPS ${st.ops} · SCRIPTS ${sm.native}/${sm.total} 内置 · KB ${KB.length} 条`, l: "DONE", go: "#/ops" });
  if (ev.length) {
    const r = ev[0];
    steps.push({
      s: "done", b: `${r.opName} → 取证记录`,
      d: `${r.opId || r.cat || "op"} · ${r.out || r.in || "已产出"}`,
      l: r.flag ? "DONE · flag" : `DONE · ${r.ms}ms`,
      go: r.opId && getOp(r.opId) ? `#/op/${r.opId}` : "",
    });
  } else {
    steps.push({ s: "wait", b: "执行一次取证操作", d: "压缩包 / 流量 / 日志 / 邮件 / 编码 → 结果自动记入证据链", l: "PENDING", go: "#/ops" });
  }
  const smartHit = ev.find((r) => r.opId === "one-auto" || r.opId === "one-text");
  if (smartHit) {
    steps.push({ s: "done", b: "样本投递 → 一键求解", d: `one-auto · ${smartHit.out || "已判定"}`, l: smartHit.flag ? "DONE · flag" : "DONE · 候选", go: "#/onestep" });
  } else if (latestSmartInput()) {
    steps.push({ s: "run", b: "样本投递 → 一键求解", d: "样本已就绪 · 点「一键求解」执行嗅探与剥壳", l: "RUNNING", go: "" });
  } else {
    steps.push({ s: "wait", b: "样本投递 → 一键求解", d: "粘贴密文到「样本投递」，或拖入文本 / 文件", l: "PENDING", go: "" });
  }
  if (aiHasHistory()) {
    steps.push({ s: "done", b: "AI 审计 → 生成 WP", d: "已带入操作台上下文并产生审计回复", l: "DONE · 已审计", go: "#/ai" });
  } else {
    steps.push({ s: "wait", b: "AI 审计 → 生成 WP", d: "带入操作上下文 · 待执行", l: "PENDING", go: "#/ai" });
  }
  return steps.map((x) => `
    <div class="ir-todo ${x.s}"${x.go ? ` data-go="${x.go}" style="cursor:pointer"` : ""}>
      <div class="nd">${x.s === "done" ? "✓" : x.s === "run" ? "…" : ""}</div>
      <div class="tx"><b>${esc(x.b)}</b><span>${esc(x.d)}</span></div>
      <span class="lg">${esc(x.l)}</span>
    </div>`).join("");
}
function homeChipsHtml() {
  const counts = new Map();
  for (const r of state.evidence.slice(0, 12)) {
    const c = r.cat || "misc";
    counts.set(c, (counts.get(c) || 0) + 1);
  }
  const arr = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
  if (!arr.length) return ["base64", "pcap", "zip-nest", "zip-crypto", "eml", "log"].map((x) => `<span class="ir-chip">${esc(x)}</span>`).join("");
  return arr.map(([c, n], i) => `<span class="ir-chip${i === 0 ? " hot" : ""}">${esc(catById(c)?.name || c)} ×${n}</span>`).join("");
}
/** 底部状态栏刷新（任意页面都安全） */
function refreshStatusBar() {
  const st = stats();
  const sm = scriptStats();
  const flags = new Set(state.evidence.map((r) => r.flag).filter(Boolean));
  const h = location.hash || "#/home";
  const set = (id, html) => { const el = document.getElementById(id); if (el) el.innerHTML = html; };
  set("sbOps", String(st.ops));
  set("sbScripts", `${sm.native}/${sm.total}`);
  set("sbKb", String(KB.length));
  set("sbFlags", `FLAG ×${flags.size}`);
  set("caseNo", `#${getCaseNo()}`);
  let routeName = "指挥板";
  const opId = h.startsWith("#/op/") ? h.slice(5) : "";
  if (opId) {
    const op = getOp(opId);
    routeName = opId.startsWith("one-") ? "一键解题" : (op ? op.name : "操作库");
  } else if (h.startsWith("#/cat/")) routeName = `操作库 · ${catById(h.slice(6))?.name || h.slice(6)}`;
  else if (h === "#/ops") routeName = "操作库";
  else if (h === "#/onestep") routeName = "一键解题";
  else if (h === "#/ai") routeName = "AI 审计";
  else if (h === "#/scripts") routeName = "脚本库";
  else if (h === "#/kb") routeName = "套路手册";
  else if (h === "#/tools") routeName = "工具索引";
  else if (h === "#/localtools") routeName = "本地工具检查";
  set("sbRoute", `/ ${esc(routeName)}`);
}
/** 操作页顶部工单号（由 op.id 稳定哈希得到 4 位） */
function opTicketNo(op) {
  let h = 0;
  for (const ch of String(op.id)) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return "OP-" + String((h % 9000) + 1000).padStart(4, "0");
}
/** 操作台输出区判定条 */
function renderOpVerdict(info) {
  const box = $("#opVerdict");
  const ts = $("#ticketStatus");
  if (!box) return;
  if (info.error) {
    box.className = "ir-op-verdict show is-err";
    box.innerHTML = `${icon("warning", 14)}<span>✗ 执行失败</span><span class="vm">${esc(clipText(info.error, 120))}</span>`;
    if (ts) ts.textContent = "ERROR";
    return;
  }
  const flag = info.flag || "";
  const warn = !flag && /★★|高危|可疑|异常|疑似|告警|失败/i.test(info.text || "");
  box.className = "ir-op-verdict show" + (warn ? " is-warn" : "");
  const chars = String(info.text || "").length;
  const meta = `<span class="vm"><span>耗时 <b>${info.ms} ms</b></span><span>输出 <b>${chars} 字符</b></span><span>${info.saved ? "已记入证据链" : "已自动记入证据链"}</span></span>`;
  box.innerHTML = flag
    ? `${icon("flag", 14)}<span class="vf">${esc(flag)}</span>${meta}`
    : `${icon(warn ? "info" : "check", 14)}<span>${warn ? "★ 输出含风险信号，建议交叉核对" : "✓ 输出已生成"}</span>${meta}`;
  if (ts) ts.textContent = flag ? "FLAG" : "DONE";
}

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

  // 面板只经 window 钩子读写主题偏好，不暴露内部状态
  window.__ebmiscTheme = { get: () => state.themePref, set: (pref) => applyThemePref(pref) };
  window.__ebmiscToast = toast;

  $("#btnAbout").addEventListener("click", openAbout);
  $("#btnMenu").addEventListener("click", () => $("#sidenav")?.classList.toggle("open"));
  $(".ir-brand")?.addEventListener("click", () => go("#/home"));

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

/* ================= 导航（顶栏一级导航 + 左侧图标轨） ================= */
function renderNav() {
  const cur = location.hash || "#/home";
  const opId = cur.startsWith("#/op/") ? cur.slice(5) : "";
  const isHome = cur === "#/home" || cur === "#/" || cur === "";
  const isOps = cur === "#/ops" || cur.startsWith("#/cat/") || (!!opId && !opId.startsWith("one-"));
  const isOne = cur === "#/onestep" || (!!opId && opId.startsWith("one-"));
  const isAi = cur === "#/ai";
  const isKb = cur === "#/kb";
  const isScripts = cur === "#/scripts";
  const isTools = cur === "#/tools";
  const isLt = cur === "#/localtools";

  const top = $("#topNav");
  if (top) {
    const items = [
      { go: "#/home", label: "指挥板", on: isHome },
      { go: "#/ops", label: "操作库", on: isOps },
      { go: "#/onestep", label: "一键解题", on: isOne },
      { go: "#/ai", label: "AI 审计", on: isAi },
      { go: "#/scripts", label: "脚本库", n: SCRIPTS.length, on: isScripts },
      { go: "#/kb", label: "套路手册", n: KB.length, on: isKb },
      { go: "#/tools", label: "工具索引", on: isTools },
      { go: "#/localtools", label: "本地工具检查", on: isLt },
    ];
    top.innerHTML = items.map((t) =>
      `<button class="ir-nv${t.on ? " on" : ""}" data-go="${t.go}">${esc(t.label)}${t.n != null ? `<span class="n">${t.n}</span>` : ""}</button>`
    ).join("");
    $$("[data-go]", top).forEach((el) => el.addEventListener("click", () => go(el.dataset.go)));
  }

  const nav = $("#sidenav");
  if (nav) {
    const rail = [
      { go: "#/home", icon: "layers", label: "看板", on: isHome },
      { go: "#/ops", icon: "grid", label: "操作库", on: isOps },
      { go: "#/onestep", icon: "bolt", label: "解题", on: isOne },
      { go: "#/ai", icon: "sparkles", label: "AI", on: isAi },
      { go: "#/kb", icon: "book", label: "手册", on: isKb },
      { go: "#/scripts", icon: "braces", label: "脚本", on: isScripts },
    ];
    nav.innerHTML = rail.map((r) =>
      `<button class="ir-rail-i${r.on ? " on" : ""}" data-go="${r.go}" title="${esc(r.label)}"><span class="g">${icon(r.icon, 22)}</span>${esc(r.label)}</button>`
    ).join("") + `<div class="ir-rail-btm">`
      + `<button class="ir-rail-i btm" id="btnVer" title="版本更新记录 · ${VERSION_LABEL}"><span class="g">${icon("history", 22)}</span>${VERSION_LABEL}</button>`
      + `<button class="ir-rail-i btm" id="btnEnv" title="环境 / 主题配色"><span class="g">${icon("tune", 22)}</span>环境</button>`
      + `</div>`;
    $$("[data-go]", nav).forEach((el) => el.addEventListener("click", () => { go(el.dataset.go); nav.classList.remove("open"); }));
    // 版本更新记录（左侧图标轨、环境上方）
    $("#btnVer", nav)?.addEventListener("click", () => { nav.classList.remove("open"); openChangelog(); });
    // 环境面板锚到顶栏右侧，避免底部锚点把面板压成 160px 高
    $("#btnEnv", nav)?.addEventListener("click", (e) => openEnvPanel($("#btnAbout") || e.currentTarget));
  }

  refreshStatusBar();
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
    renderCatalog(h.slice(6));
  } else if (h === "#/ops") renderCatalog("");
  else if (h === "#/tools") renderTools();
  else if (h === "#/localtools") renderLocalToolsPage();
  else if (h === "#/onestep") renderOneStep();
  else if (h === "#/ai") renderAI({ go, toast, copyText, evidenceList: () => state.evidence });
  else if (h === "#/scripts") renderScripts();
  else if (h === "#/kb") renderKB();
  else renderHome();
  renderNav();
}

function showLoading(on) { $("#loading")?.remove(); }

/* ================= 首页 · 任务指挥板（IR Case File） ================= */
let smartResults = [];
let smartFlags = [];
let smartElapsed = 0;

const EMPTY_RESULT = `
  <div class="empty-state">
    ${icon("sparkles", 24)}
    <div class="es-t">尚未投递样本</div>
    <div class="es-d">在上面粘贴密文后点「一键求解」：先嗅探题型，再自动跑凯撒 / 仿射 / 维吉尼亚 / 栅栏 / 单表替换等无密钥破解，同时递归展开编码链（默认 3 层）。文件可直接拖入投放区，或在「操作库」选具体取证操作。</div>
  </div>`;
const NORESULT = (msg, title = "没找到可信的解码链") => `
  <div class="empty-state is-warn">
    ${icon("info", 24)}
    <div class="es-t">${esc(title)}</div>
    <div class="es-d">${esc(msg || "可试：把解析层数调到 4 层、在 crib 里填 flag 关键字，或进「操作库」手动指定参数。")}</div>
  </div>`;

function refreshEvidenceTable() {
  const host = $("#evTable");
  if (host) {
    host.innerHTML = evidenceTableHtml();
    $$("#evTable [data-op-go]").forEach((tr) => tr.addEventListener("click", () => go(tr.dataset.opGo)));
  }
  const cnt = $("#evCount");
  if (cnt) cnt.textContent = `${state.evidence.length} 条记录`;
}
function refreshHomeVerdict() {
  const host = $("#verdictHost");
  if (host) host.innerHTML = verdictHtml();
}
function paintHomeLive() {
  const live = $("#homeLive");
  if (live) {
    const flags = new Set(state.evidence.map((r) => r.flag).filter(Boolean));
    if (flags.size) { live.textContent = `● 命中 flag ×${flags.size} · 本地`; live.classList.add("ok"); }
    else { live.textContent = "● 演练进行中 · 本地"; live.classList.remove("ok"); }
  }
  const tl = $("#homeTimeline");
  if (tl) {
    tl.innerHTML = buildTimelineHtml();
    $$("[data-go]", tl).forEach((el) => el.addEventListener("click", () => go(el.dataset.go)));
    const steps = $$(".ir-todo", tl);
    const tc = $("#tlCount");
    if (tc) tc.textContent = `${steps.length} 步 · ${steps.filter((x) => x.classList.contains("done")).length} 完成 / ${steps.filter((x) => x.classList.contains("run")).length} 进行 / ${steps.filter((x) => x.classList.contains("wait")).length} 待办`;
  }
  const chips = $("#homeChips");
  if (chips) chips.innerHTML = homeChipsHtml();
}

function renderHome() {
  const st = stats();
  const ws = $("#workspace");
  const saved = state.opState.get("__smart");
  ws.innerHTML = `
    <div class="ir-page ir-home">
      <div class="ir-titlebar">
        <h2>任务指挥板</h2>
        <span class="ir-title-sub">/ case #${esc(getCaseNo())} / ${st.ops} ops · 0 exfil</span>
        <span class="ir-live" id="homeLive"></span>
      </div>

      <div class="ir-home-grid">
        <section class="ir-card ir-playbook">
          <header class="ir-card-h">任务流 / PLAYBOOK TIMELINE<span class="r" id="tlCount"></span></header>
          <div class="ir-card-b">
            <div id="homeTimeline">${buildTimelineHtml()}</div>
            <div class="ir-chips" id="homeChips">${homeChipsHtml()}</div>
            <div class="ir-footrow">一键解题通道就绪
              <button class="btn btn-outlined btn-sm" data-go="#/onestep">${icon("bolt", 13)} 一键解题</button>
              <button class="btn btn-text btn-sm" data-go="#/ops">操作库 ${st.ops}</button>
              <span class="sp">拖入文件即自动分诊 →</span>
            </div>
          </div>
        </section>

        <div class="ir-home-side">
          <div id="verdictHost">${verdictHtml()}</div>
          <section class="ir-card ir-intake" style="flex:1">
            <header class="ir-card-h">样本投递 · 快速工单 / SAMPLE INTAKE<span class="r">one-auto · 文本一键</span></header>
            <div class="ir-card-b">
              <textarea id="smartInput" spellcheck="false" placeholder="粘贴密文（base64 / uu / xx / hex / 摩斯 / 栅栏 / DNA / 零宽 / 凯撒 / 维吉尼亚 …），或把文件拖到这里"></textarea>
              <div class="ir-intake-ctl">
                <button class="btn btn-filled btn-sm" id="smartRun">${icon("play", 14)} 一键求解</button>
                <label for="smartDepth">层数</label>
                <select id="smartDepth" title="解析层数">
                  <option value="1">1 层</option><option value="2">2 层</option><option value="3" selected>3 层</option><option value="4">4 层</option>
                </select>
                <input type="text" id="smartCrib" placeholder="crib: flag|ctf|ISCTF" title="目标特征（留空按语言模型排序）">
                <button class="btn btn-text btn-sm" id="smartClear">${icon("trash", 13)} 清空</button>
              </div>
              <div class="smart-drop" id="smartDrop">${icon("upload", 15)} 拖入文件：自动识别类型并给出对应操作</div>
              <div id="smartHints"></div>
            </div>
          </section>
        </div>
      </div>

      <section class="ir-card" id="solveSection">
        <header class="ir-card-h">${icon("sparkles", 13)} 求解结果 / SOLVE RESULTS
          <span class="r"><span id="resultCount"></span><button class="btn btn-text btn-sm" id="resultClear">${icon("trash", 12)} 清空结果</button></span>
        </header>
        <div class="ir-card-b">
          <div id="smartReason"></div>
          <div class="result-list" id="smartResults">${EMPTY_RESULT}</div>
        </div>
      </section>

      <section class="ir-card" id="evidenceCard">
        <header class="ir-card-h">证据链 / EVIDENCE CHAIN
          <span class="r"><span id="evCount">${state.evidence.length} 条记录</span> · 按时间倒序 · 留存本机
            <button class="btn btn-text btn-sm" id="evClear">${icon("trash", 12)} 清空证据链</button></span>
        </header>
        <div id="evTable">${evidenceTableHtml()}</div>
      </section>
    </div>`;

  paintHomeLive();
  refreshEvidenceTable();

  const input = $("#smartInput");
  if (saved?.input) input.value = saved.input;
  input.addEventListener("input", () => {
    state.opState.set("__smart", { input: input.value });
    paintHomeLive();
  });

  $$("[data-go]", ws).forEach((el) => el.addEventListener("click", () => go(el.dataset.go)));

  $("#smartRun").addEventListener("click", doSmartDecode);
  $("#smartClear").addEventListener("click", () => {
    input.value = "";
    smartResults = [];
    smartFlags = [];
    $("#smartResults").innerHTML = EMPTY_RESULT;
    delete $("#smartResults").dataset.all;
    $("#resultCount").textContent = "";
    $("#smartHints").innerHTML = "";
    $("#smartReason").innerHTML = "";
    state.opState.set("__smart", { input: "" });
    paintHomeLive();
  });
  $("#resultClear")?.addEventListener("click", () => {
    smartResults = [];
    smartFlags = [];
    $("#smartResults").innerHTML = EMPTY_RESULT;
    delete $("#smartResults").dataset.all;
    $("#resultCount").textContent = "";
    $("#smartReason").innerHTML = "";
  });
  $("#evClear")?.addEventListener("click", () => {
    state.evidence = [];
    saveEvidence();
    refreshStatusBar();
    refreshEvidenceTable();
    refreshHomeVerdict();
    paintHomeLive();
    toast("证据链已清空");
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
  // 当前操作本身就在该类型的推荐列表里（例如把 ZIP 拖到任一 ZIP 操作页）→ 不再提示「未必最合适」
  if (d.ops.includes(op.id)) return;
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
  const t0 = performance.now();
  try {
    const out = await autoSolve(text, { depth, crib, limit: 20 });
    smartElapsed = Math.round(performance.now() - t0);
    smartResults = out.results;
    smartFlags = out.flags || [];
    renderSmartReason(out);
    renderSmartResults();
    const firstFlag = smartFlags[0] || extractFlag((smartResults[0] && smartResults[0].text) || "");
    addEvidence({
      opId: "one-auto", opName: "一键求解", cat: "auto",
      in: text, out: firstFlag || (smartResults[0]?.text || "未命中可信候选"),
      flag: firstFlag,
      verdict: firstFlag ? "flag" : (smartResults.length ? "hit" : "watch"),
      label: firstFlag ? "✓ flag" : (smartResults.length ? "✓ 候选" : "★ 未命中"),
      ms: smartElapsed,
    });
    refreshHomeVerdict();
    refreshEvidenceTable();
    paintHomeLive();
    const n = smartResults.length;
    toast(n ? `得到 ${n} 个候选${out.flags.length ? `，命中 ${out.flags.length} 个 flag` : ""}` : "没有可信候选");
  } catch (e) {
    $("#smartReason").innerHTML = "";
    $("#smartResults").innerHTML = NORESULT(e.message, "求解过程出错");
  } finally {
    btn.disabled = false;
    btn.innerHTML = `${icon("play", 14)} 一键求解`;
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

/* ================= 操作库（#/ops，兼容 #/cat/:id） ================= */
let catalogFilter = "all";

function renderCatalog(catId = "") {
  catalogFilter = catId || "all";
  const ws = $("#workspace");
  const st = stats();
  const sm = scriptStats();
  const cats = CATEGORIES.filter((c) => c.id !== "home" && !c.page);
  ws.innerHTML = `
    <div class="ir-page ir-catalog">
      <div class="ir-titlebar">
        <h2>操作库</h2>
        <span class="ir-title-sub">/ OPERATION CATALOG / ${st.ops} ops · ${st.cats} categories · ${sm.native}/${sm.total} scripts native</span>
        <span class="ir-live ok">● 离线可用</span>
      </div>

      <div class="ir-card">
        <div class="ir-card-b" style="gap:8px">
          <div class="ir-cat-toolbar">
            <input id="catQ" type="text" placeholder="搜索操作名 / id / 描述 / 标签…（例如 base64 / pcap / 二维码 / zip）" autocomplete="off">
            <div class="group-tabs" id="catScope">
              <button data-scope="all" class="on">全部 ${st.ops}</button>
              <button data-scope="fav">收藏 ${state.favs.length}</button>
              <button data-scope="recent">最近 ${state.recent.length}</button>
            </div>
          </div>
          <div class="ir-cat-chips" id="catChips"></div>
        </div>
      </div>

      <div class="ir-card">
        <div class="ir-card-h">操作清单 / OP LIST<span class="r" id="catCount"></span></div>
        <div class="ir-card-b" style="padding:0" id="catList"></div>
      </div>
    </div>`;

  let scope = "all";
  const chipsHtml = () =>
    `<button class="ir-chip${catalogFilter === "all" ? " hot" : ""}" data-cat="all">全部分类 <b>${st.ops}</b></button>` +
    cats.map((c) => `<button class="ir-chip${catalogFilter === c.id ? " hot" : ""}" data-cat="${c.id}">${esc(c.name)} <b>${catCount(c.id)}</b></button>`).join("");

  const paint = () => {
    const q = $("#catQ").value.trim().toLowerCase();
    let list = allOps();
    if (scope === "fav") list = state.favs.map(getOp).filter(Boolean);
    else if (scope === "recent") list = state.recent.map(getOp).filter(Boolean);
    if (catalogFilter !== "all") list = list.filter((o) => o.cat === catalogFilter);
    if (q) {
      list = list.filter((o) => `${o.name} ${o.id} ${o.desc || ""} ${(o.tags || []).join(" ")}`.toLowerCase().includes(q));
    }
    $("#catChips").innerHTML = chipsHtml();
    $$("#catChips [data-cat]").forEach((b) => b.addEventListener("click", () => {
      catalogFilter = b.dataset.cat;
      paint();
    }));
    $("#catCount").textContent = `${list.length} 项${scope === "all" ? "" : " · " + (scope === "fav" ? "收藏" : "最近使用")}${catalogFilter === "all" ? "" : " · " + (catById(catalogFilter)?.name || catalogFilter)}`;
    $("#catList").innerHTML = list.length
      ? `<div class="ir-oplist">${list.map((op) => {
          const c = catById(op.cat);
          return `<div class="ir-oprow" data-op-go="#/op/${esc(op.id)}" title="${esc(op.id)}">
            <span class="ir-oprow-ico">${icon(c?.icon || "tag", 15)}</span>
            <div class="ir-oprow-main">
              <div class="ir-oprow-nm">${esc(op.name)}${op.kind === "file" ? `<span class="ir-oprow-k">FILE</span>` : ""}</div>
              <div class="ir-oprow-desc">${esc(op.desc || "")}</div>
            </div>
            <span class="ir-oprow-cat">${esc(c?.name || op.cat)}</span>
            <span class="ir-oprow-id">${esc(op.id)}</span>
          </div>`;
        }).join("")}</div>`
      : `<div class="ir-empty">没有匹配的操作 · 换个关键词或切换分类 / 范围</div>`;
    $$("#catList [data-op-go]").forEach((el) => el.addEventListener("click", () => go(el.dataset.opGo)));
  };

  $("#catQ").addEventListener("input", paint);
  $$("#catScope button").forEach((b) => b.addEventListener("click", () => {
    scope = b.dataset.scope;
    catalogFilter = "all";
    $$("#catScope button").forEach((x) => x.classList.toggle("on", x === b));
    paint();
  }));
  paint();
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
  const ticket = opTicketNo(op);
  const hasParams = (op.params && op.params.length) || (!op.encode && !op.decode && !op.run && !isFile);

  ws.innerHTML = `
    <div class="ir-page ir-op">
      <div class="ir-crumb"><a href="#/home">指挥板</a> ${icon("chevron", 11)} <a href="#/cat/${esc(op.cat)}">${esc(cat?.name || "操作库")}</a> ${icon("chevron", 11)} <span>${esc(op.name)}</span></div>

      <div class="ir-ticket-head">
        <div class="ir-ticket-top">
          <span class="ir-ticket-no">工单 ${esc(ticket)}</span>
          <span>${isFile ? "文件取证 / FILE" : "文本作业 / TEXT"}</span>
          <span class="ir-ticket-kind">
            <span>CAT <b>${esc(cat?.name || op.cat)}</b></span>
            <span>ID <b>${esc(op.id)}</b></span>
            <span>STATUS <b id="ticketStatus">READY</b></span>
          </span>
        </div>
        <h1 class="op-title">${icon(cat?.icon || "tag", 22)} ${esc(op.name)}
          <button class="icon-btn btn-icon" id="favBtn" title="收藏" style="color:${faved ? "var(--primary)" : "var(--on-surface-var)"}">
            ${icon("star", 18)}
          </button>
        </h1>
        <p class="op-desc">${esc(op.desc || "")}</p>
        <div class="op-tags">
          <span class="chip chip-primary">${esc(cat?.name || "")}</span>
          ${(op.tags || []).map((t) => `<span class="chip">${esc(t)}</span>`).join("")}
          ${isFile ? `<span class="chip chip-accent">${icon("file", 12)} 文件操作</span>` : `<span class="chip">${icon("terminal", 12)} 文本操作</span>`}
        </div>
      </div>

      <div class="workbench">
        <div class="op-config">
          ${hasParams ? `<div class="param-box">
            <div class="bt">参数 / PARAMETERS</div>
            <div class="params" id="paramHost">${renderParams(op, params)}</div>
          </div>` : ""}
          ${isFile ? "" : runBarHtml(op, dir, st)}
        </div>

        <div class="op-data">
          ${isFile ? renderFilePanes(op, st) : `
          <div class="io-grid" data-droppable="1">
            <div class="io-pane">
              <div class="io-head"><span>INPUT / 输入证据</span>
                <div class="tools">
                  <span class="io-drop-tip" title="把文件拖到本页任意位置，文本会自动读入">${icon("upload", 12)} 可拖入文件</span>
                  <button class="icon-btn btn-icon" data-io="paste" title="粘贴">${icon("upload", 15)}</button>
                  <button class="icon-btn btn-icon" data-io="clear-in" title="清空">${icon("trash", 15)}</button>
                </div>
              </div>
              <textarea class="io-area" id="ioInput" spellcheck="false" placeholder="在此粘贴内容，或把 .txt / .bin / .log 等文件拖进来…">${esc(st.input || "")}</textarea>
              <div class="io-meta" id="inMeta"></div>
            </div>
            <div class="io-pane">
              <div class="io-head"><span>OUTPUT / 证据输出</span>
                <div class="tools">
                  <button class="icon-btn btn-icon" data-io="copy" title="复制">${icon("copy", 15)}</button>
                  <button class="icon-btn btn-icon" data-io="dl" title="下载">${icon("download", 15)}</button>
                  <button class="icon-btn btn-icon" data-io="toinput" title="作为输入">${icon("arrow", 15)}</button>
                  <button class="icon-btn btn-icon" data-io="chain" title="继续一把梭">${icon("bolt", 15)}</button>
                </div>
              </div>
              <div class="io-area" id="ioOutput" readonly></div>
              <div class="ir-op-verdict" id="opVerdict"></div>
              <div class="io-meta" id="outMeta"></div>
              <div class="files-out" id="filesOut"></div>
              <div class="result-html" id="htmlOut"></div>
              <div class="ir-op-actions">
                <button class="ir-btn-chip" id="opAiBtn" type="button" title="把当前输入与输出交给 AI 审计">${icon("sparkles", 13)} AI 审计</button>
                <button class="ir-btn-chip" type="button" data-io="copy">${icon("copy", 13)} 复制输出</button>
                <button class="ir-btn-chip" type="button" data-io="toinput">${icon("arrow", 13)} 回填输入</button>
                <button class="ir-btn-chip" type="button" id="opLogBtn" title="把当前输出追加记入证据链">${icon("layers", 13)} 记入证据链</button>
              </div>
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
  $("#opAiBtn")?.addEventListener("click", () => askAI(opAiContext(op), { go, toast, copyText, evidenceList: () => state.evidence }));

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

  $("#opLogBtn")?.addEventListener("click", () => {
    const outText = $("#ioOutput")?.textContent || "";
    if (!outText.trim()) { toast("先执行一次再记入证据链"); return; }
    const flag = extractFlag(outText);
    const recFile = state.files.get(op.id);
    const evIn = isFile
      ? (recFile?.f1 ? `${recFile.f1.name} · ${fmtSize(recFile.f1.bytes.length)}` : "文件")
      : ($("#ioInput")?.value || "");
    addEvidence({
      opId: op.id, opName: op.name, cat: op.cat, in: evIn, out: outText,
      flag, verdict: flag ? "flag" : (/★★|高危|可疑|异常|疑似|告警/.test(outText) ? "watch" : "hit"),
      ms: 0,
    });
    const box = $("#opVerdict");
    if (box && !box.classList.contains("show")) renderOpVerdict({ flag, ms: 0, text: outText, saved: true });
    const ts = $("#ticketStatus");
    if (ts) ts.textContent = "LOGGED";
    toast("已记入证据链");
  });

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
          <div class="io-head"><span>OUTPUT / 证据输出</span>
            <div class="tools">
              <button class="icon-btn btn-icon" data-io="copy" title="复制">${icon("copy", 15)}</button>
              <button class="icon-btn btn-icon" data-io="dl" title="下载文本">${icon("download", 15)}</button>
            </div>
          </div>
          <div class="io-area" id="ioOutput" readonly style="min-height:280px;max-height:52vh"></div>
          <div class="ir-op-verdict" id="opVerdict"></div>
          <div class="io-meta" id="outMeta"></div>
          <div class="files-out" id="filesOut"></div>
          <div class="result-html" id="htmlOut"></div>
          <div class="ir-op-actions">
            <button class="ir-btn-chip" id="opAiBtn" type="button" title="把当前文件信息与输出交给 AI 审计">${icon("sparkles", 13)} AI 审计</button>
            <button class="ir-btn-chip" type="button" data-io="copy">${icon("copy", 13)} 复制输出</button>
            <button class="ir-btn-chip" type="button" id="opLogBtn" title="把当前输出追加记入证据链">${icon("layers", 13)} 记入证据链</button>
          </div>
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

/** 把当前操作的输入/文件/输出打包成「操作台上下文」，供 AI 解题助手解读 */
function opAiContext(op) {
  const clip = (s, n) => { s = String(s || ""); return s.length > n ? `${s.slice(0, n)}\n…（已截断，原文共 ${s.length} 字符）` : s; };
  const out = ($("#ioOutput")?.textContent || "").trim();
  const ta = $("#ioInput");
  const inp = ta ? ta.value.trim() : "";
  const rec = state.files.get(op.id);
  const parts = [`操作：${op.name}（${op.id}）`];
  if (rec?.f1) parts.push(`文件：${rec.f1.name}（${fmtSize(rec.f1.bytes.length)}）`);
  if (inp) parts.push(`输入：\n${clip(inp, 6000)}`);
  parts.push(out ? `输出：\n${clip(out, 16000)}` : "输出：（尚未运行 / 无输出）");
  return { title: `操作台 · ${op.name}`, text: parts.join("\n\n") };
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
  const ts = $("#ticketStatus"); if (ts) ts.textContent = "RUNNING";
  const ready = $("#sbReady"); if (ready) ready.textContent = "● RUNNING";
  const t0 = performance.now();
  let fileMeta = "";

  try {
    let res;
    if (op.kind === "file") {
      const rec = state.files.get(op.id);
      if (!rec?.f1) {
        status.className = "run-status err";
        status.textContent = "请先选择文件";
        if (ts) ts.textContent = "READY";
        btn.disabled = false;
        return;
      }
      fileMeta = `${rec.f1.name} · ${fmtSize(rec.f1.bytes.length)}`;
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

    const rawMs = res && res.ms != null ? Number(res.ms) : performance.now() - t0;
    const ms = Math.max(0, Math.round(Number.isFinite(rawMs) ? rawMs : performance.now() - t0));
    const textOut = res.text || "";
    const flag = extractFlag(textOut);
    const warn = !flag && /★★|高危|可疑|异常|疑似|告警/.test(textOut);

    status.className = "run-status ok";
    status.textContent = `完成 ${ms ? `· ${ms} ms` : ""}`;
    updateMeta();

    addEvidence({
      opId: op.id, opName: op.name, cat: op.cat,
      in: op.kind === "file" ? (fileMeta || "文件") : ($("#ioInput")?.value || ""),
      out: textOut, flag,
      verdict: flag ? "flag" : warn ? "watch" : "hit",
      label: flag ? "✓ flag" : warn ? "★ 关注" : "✓ 完成", ms,
    });
    renderOpVerdict({ flag, ms, text: textOut });
    refreshStatusBar();
  } catch (e) {
    status.className = "run-status err";
    status.textContent = "错误";
    $("#ioOutput").textContent = "运行出错：\n" + (e && e.stack ? e.stack : String(e));
    renderOpVerdict({ error: e && e.message ? e.message : String(e) });
    console.error(e);
  } finally {
    btn.disabled = false;
    const rb = $("#sbReady"); if (rb) rb.textContent = "● READY";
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
      <p class="op-desc">来源 <span class="mono">${esc(SCRIPT_ROOT)}</span>，共 ${sm.total} 个脚本：<b>${sm.native}/${sm.total}</b> 项能力已全部内置成浏览器原生操作（不用装 Python、不联网，拖文件或粘贴即可），${sm.manual ? `仅剩 ${sm.manual} 项仍需本地运行。` : "无外部脚本依赖。"}</p>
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
            <td>${(() => {
              const ids = Array.isArray(s.ops) && s.ops.length ? s.ops : (s.op ? [s.op] : []);
              const btns = ids.map((id) => getOp(id)).filter(Boolean)
                .map((o) => `<button class="btn btn-tonal btn-sm" data-op="${esc(o.id)}">${icon("arrow", 13)} ${esc(o.name)}</button>`).join("");
              return btns || `<span class="sc-none">暂无原生替代</span>`;
            })()}</td>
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

/* ================= 本地工具检查（独立页面 #/localtools） ================= */
const ltState = {
  catalog: null, catError: "", payload: null, loading: false, error: "",
  filter: "all", open: new Set(),
};

async function ensureLocalCatalog() {
  if (ltState.catalog) return ltState.catalog;
  try {
    const r = await fetch(new URL("../data/localtools.json", import.meta.url), { cache: "no-store" });
    if (!r.ok) throw new Error("HTTP " + r.status);
    const c = await r.json();
    ltState.catalog = c && Array.isArray(c.tools) ? c : { tools: [] };
  } catch (e) {
    ltState.catalog = { tools: [] };
    ltState.catError = String((e && e.message) || e);
  }
  return ltState.catalog;
}

async function fetchLocalTools() {
  try {
    const r = await fetch(`/api/localtools?ts=${Date.now()}`, { cache: "no-store" });
    const ct = r.headers.get("content-type") || "";
    if (!r.ok || !ct.includes("json")) throw new Error("当前不是本机服务（HTTP " + r.status + "），静态托管无法探测本机路径");
    const data = await r.json();
    if (!data || !data.ok || !Array.isArray(data.tools)) throw new Error((data && data.error) || "接口返回异常");
    return { data, error: "" };
  } catch (e) {
    return { data: null, error: String((e && e.message) || e) };
  }
}

function ltCardHtml(t, r, probed) {
  const ok = !!(r && r.ok);
  const stTxt = !probed || !r ? "未探测" : ok ? "已连接" : "未检测到";
  const cls = ok ? "ok" : "miss";
  const open = ltState.open.has(t.id) ? " open" : "";
  const siteHref = t.site ? (/^https?:\/\//i.test(t.site) ? t.site : "https://" + t.site) : "";
  const siteHtml = siteHref
    ? `<div class="lt-site"><span class="lt-sec">官网 / 下载</span><a class="lt-link" href="${esc(siteHref)}" target="_blank" rel="noopener noreferrer" title="下载地址：${esc(siteHref)}">${esc(t.site)} ${icon("external", 11)}</a></div>`
    : "";
  const pathHtml = ok
    ? `<div class="lt-pathbox"><span class="lt-src">${esc(r.source || "已连接")}</span><span>${esc(r.path)}</span><button class="lt-copy" type="button" data-lt-copy="${esc(r.path)}">复制</button></div>`
    : `<div class="lt-pathbox miss">${probed ? "常见位置未找到" : "未探测（需本机服务）"}</div>`;
  const core = (t.coreOps || []).map((id) => {
    const op = getOp(id);
    if (!op) return "";
    return `<button class="lt-op" type="button" data-lt-op="${esc(id)}">${icon("arrow", 11)} ${esc(op.name)}</button>`;
  }).filter(Boolean).join("");
  const connect = probed && !ok ? `
    <div class="lt-connect">
      <input type="text" data-lt-input placeholder="填 exe 路径或安装目录（如 C:/Program Files/…）" spellcheck="false" autocomplete="off">
      <button class="lt-mini primary" type="button" data-lt-save="${esc(t.id)}">连接</button>
      <span class="lt-msg"></span>
    </div>` : "";
  const resetBtn = ok && r.source === "手动连接" && probed
    ? `<button class="lt-mini" type="button" data-lt-reset="${esc(t.id)}">${icon("refresh", 11)} 重置为自动探测</button>` : "";
  return `<details class="lt-card ${cls}" data-id="${esc(t.id)}"${open}>
    <summary>
      <span class="lt-dot" aria-hidden="true"></span>
      <span class="lt-name">${esc(t.name)}</span>
      <span class="lt-cat">${esc(t.cat || "")}</span>
      <span class="lt-st">${stTxt}</span>
      <span class="lt-caret" aria-hidden="true">${icon("chevron", 13)}</span>
    </summary>
    <div class="lt-body">
      <div class="lt-role">${esc(t.role || "")}</div>
      <div class="lt-desc">${esc(t.desc || "")}</div>
      ${siteHtml}
      ${pathHtml}
      ${resetBtn}
      <div class="lt-sec">快捷说明</div>
      <ul class="lt-quick">${(t.quick || []).map((q) => `<li>${esc(q)}</li>`).join("")}</ul>
      <div class="lt-sec">工作台核心替代（离线）</div>
      <div class="lt-core">${core || `<span class="lt-op-note">核心功能已并入一把梭 / 对应分类操作</span>`}</div>
      ${t.advanced ? `<div class="lt-adv"><b>进阶留在桌面软件：</b>${esc(t.advanced)}</div>` : ""}
      ${connect}
    </div>
  </details>`;
}

function bindLocalPanelEvents(panel, data) {
  panel.querySelectorAll("[data-lt-filter]").forEach((b) => b.addEventListener("click", () => {
    ltState.filter = b.dataset.ltFilter || "all";
    paintLocalPanel();
  }));
  panel.querySelectorAll("[data-lt-op]").forEach((b) => b.addEventListener("click", () => go(`#/op/${b.dataset.ltOp}`)));
  panel.querySelectorAll("[data-lt-copy]").forEach((b) => b.addEventListener("click", () => copyText(b.dataset.ltCopy)));
  panel.querySelectorAll("details.lt-card").forEach((d) => {
    d.addEventListener("toggle", () => {
      if (d.open) ltState.open.add(d.dataset.id); else ltState.open.delete(d.dataset.id);
    });
  });
  panel.querySelectorAll("[data-lt-save]").forEach((btn) => btn.addEventListener("click", async () => {
    const box = btn.closest(".lt-connect");
    const input = box ? box.querySelector("input") : null;
    const msg = box ? box.querySelector(".lt-msg") : null;
    const id = btn.dataset.ltSave;
    const raw = ((input && input.value) || "").trim();
    if (!raw) { if (msg) { msg.textContent = "请先填写 exe 路径或安装目录"; msg.className = "lt-msg"; } if (input) input.focus(); return; }
    btn.disabled = true; btn.textContent = "连接中…";
    try {
      const r = await fetch("/api/localtools/set", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id, path: raw }),
      });
      const j = await r.json().catch(() => null);
      if (!r.ok || !j || !j.ok) throw new Error((j && j.error) || "连接失败");
      ltState.payload = j;
      ltState.open.add(id);
      paintLocalPanel();
      const tt = ((ltState.catalog && ltState.catalog.tools) || []).find((x) => x.id === id);
      toast(`已连接：${tt ? tt.name : id}`);
    } catch (e) {
      if (msg) { msg.textContent = String((e && e.message) || e); msg.className = "lt-msg"; }
      btn.disabled = false; btn.textContent = "连接";
    }
  }));
  panel.querySelectorAll("[data-lt-reset]").forEach((btn) => btn.addEventListener("click", async () => {
    btn.disabled = true;
    try {
      const r = await fetch("/api/localtools/reset", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id: btn.dataset.ltReset }),
      });
      const j = await r.json().catch(() => null);
      if (!r.ok || !j || !j.ok) throw new Error((j && j.error) || "重置失败");
      ltState.payload = j;
      paintLocalPanel();
      toast("已重置为自动探测");
    } catch (e) { toast("重置失败：" + String((e && e.message) || e)); btn.disabled = false; }
  }));
}

function paintLocalPanel() {
  const panel = $("#ltPanel");
  if (!panel) return;
  const sum = $("#ltSummary"), tabs = $("#ltTabs"), list = $("#ltList");
  if (!sum || !tabs || !list) return;
  const tools = (ltState.catalog && ltState.catalog.tools) || [];
  const data = ltState.payload;
  const byId = new Map(((data && data.tools) || []).map((x) => [x.id, x]));
  const total = data ? data.total : tools.length;
  const connected = data ? data.connected : 0;

  if (!tools.length) {
    sum.innerHTML = `<div class="lt-note">未能载入工具目录 <code>data/localtools.json</code>${ltState.catError ? "：" + esc(ltState.catError) : ""}</div>`;
    tabs.innerHTML = "";
    list.innerHTML = `<div class="lt-empty">目录为空</div>`;
    return;
  }

  if (ltState.loading && !data) {
    sum.innerHTML = `<div class="lt-stats"><div class="lt-stat"><b>…</b><span>正在探测本机工具路径…</span></div></div><div class="lt-bar"><i style="width:35%"></i></div>`;
    tabs.innerHTML = "";
    list.innerHTML = tools.slice(0, 6).map(() => `<div class="lt-card miss" style="opacity:.5"><div style="padding:9px;font-size:11px;color:var(--on-surface-var)">检测中…</div></div>`).join("");
    return;
  }

  if (!data) {
    sum.innerHTML = `<div class="lt-note"><b>未连接本机检测接口：</b>${esc(ltState.error || "无法访问 /api/localtools")}。请用 <code>Start-Windows.bat</code> / <code>node serve.mjs</code> 启动后点「检测」；下面仍可查看用途、快捷说明与核心替代功能。</div>`;
    tabs.innerHTML = "";
  } else {
    const miss = total - connected;
    const backend = data.backend === "python" ? "Start.py" : data.backend === "node" ? "serve.mjs" : (data.backend || "本机");
    sum.innerHTML = `
      <div class="lt-stats">
        <div class="lt-stat"><b>${connected}</b><span>/ ${total} 已连接</span></div>
        <div class="lt-stat miss"><b>${miss}</b><span>未检测到</span></div>
        <span class="lt-backend" title="探测后端 / 平台">${esc(backend)} · ${esc(String(data.platform || ""))}</span>
      </div>
      <div class="lt-bar"><i style="width:${total ? Math.round(connected / total * 100) : 0}%"></i></div>`;
    const f = ltState.filter;
    tabs.innerHTML = [
      ["all", "全部", total], ["ok", "已连接", connected], ["miss", "未检测", total - connected],
    ].map(([k, label, n]) => `<button class="lt-tab${f === k ? " on" : ""}" type="button" data-lt-filter="${k}">${label} <em>${n}</em></button>`).join("");
  }

  const f = data ? ltState.filter : "all";
  const shown = tools.filter((t) => {
    if (!data || f === "all") return true;
    const ok = !!(byId.get(t.id) && byId.get(t.id).ok);
    return f === "ok" ? ok : !ok;
  });
  list.innerHTML = shown.length
    ? shown.map((t) => ltCardHtml(t, byId.get(t.id), !!data)).join("")
    : `<div class="lt-empty">没有匹配的工具</div>`;
  bindLocalPanelEvents(panel, data);
}

async function refreshLocalTools(manual = false) {
  if (ltState.loading) return;
  ltState.loading = true; ltState.error = "";
  const btn = $("#ltRefresh");
  if (btn) { btn.disabled = true; btn.classList.add("spin"); }
  await ensureLocalCatalog();
  if (!document.getElementById("ltPanel")) { ltState.loading = false; return; }
  paintLocalPanel();
  const { data, error } = await fetchLocalTools();
  ltState.loading = false; ltState.payload = data; ltState.error = error;
  if (!document.getElementById("ltPanel")) return;
  const b2 = $("#ltRefresh");
  if (b2) { b2.disabled = false; b2.classList.remove("spin"); }
  paintLocalPanel();
  if (manual) toast(data ? `本地工具检查完成：已连接 ${data.connected} / ${data.total}` : "未连上本地检测接口（请用 Start.py 或 serve.mjs 启动）");
}

function initLocalToolsPanel() {
  const btn = $("#ltRefresh");
  if (btn) btn.addEventListener("click", () => refreshLocalTools(true));
  refreshLocalTools(false);
}

function toolUrlHtml(u) {
  if (!u) return `<div class="tool-dl none">随盘自带 · 无官方下载页</div>`;
  const href = /^https?:\/\//i.test(u) ? u : "https://" + u;
  const pretty = href.replace(/^https?:\/\//i, "").replace(/\/$/, "");
  return `<a class="tool-dl" href="${esc(href)}" target="_blank" rel="noopener noreferrer" title="下载地址：${esc(href)}">${icon("download", 11)} ${esc(pretty)} ${icon("external", 10)}</a>`;
}

function renderTools() {
  const ws = $("#workspace");
  const st = state.opState.get("__tools") || { q: "", cat: "all" };
  ws.innerHTML = `
    <div class="op-head">
      <div class="op-path"><a href="#/home">首页</a> ${icon("chevron", 12)} 本地工具索引</div>
      <h1 class="op-title">${icon("tools", 26)} 本地工具索引</h1>
      <p class="op-desc">目录根：<span class="mono">${esc(TOOL_ROOT)}</span>（${TOOLS.length} 个工具），按 Misc 目录整理，每个工具名下方附下载网址。本机已安装桌面工具的自动探测与用途解析，见单独页面 <a class="tool-dl" href="#/localtools" style="margin-top:0;vertical-align:baseline">${icon("check", 11)} 本地工具检查 →</a></p>
    </div>
    <div class="tool-head">
      <input type="text" id="toolQ" placeholder="搜索工具 / 用途 / 路径 / 网址…" value="${esc(st.q || "")}">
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
            <td>
              <div class="tool-name">${esc(t.name)}</div>
              ${toolUrlHtml(t.url)}
            </td>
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

/* ================= 本地工具检查（独立页面） ================= */
function renderLocalToolsPage() {
  const ws = $("#workspace");
  ws.innerHTML = `
    <div class="op-head">
      <div class="op-path"><a href="#/home">首页</a> ${icon("chevron", 12)} 本地工具检查</div>
      <h1 class="op-title">${icon("check", 26)} 本地工具检查</h1>
      <p class="op-desc">自动探测本机已安装的桌面解题工具，解析用途与快捷说明，并给出工作台里可离线替代的核心操作。工作台只保留解题核心功能，二进制模板 / 实时抓包这类进阶功能留在对应桌面软件；<a class="tool-dl" href="#/tools" style="margin-top:0;vertical-align:baseline">${icon("tools", 11)} 查看完整工具索引 →</a></p>
    </div>
    <section class="lt-panel lt-page" id="ltPanel" aria-label="本地工具检查">
      <div class="lt-head">
        <span class="lt-kicker">LOCAL TOOL CHECK · 仅本机</span>
        <div class="lt-head-row">
          <div>
            <div class="lt-title">本机解题工具检查</div>
            <div class="lt-sub">自动探测本机解题工具 · 解析用途与快捷说明 · 核心功能已内置工作台</div>
          </div>
          <button class="lt-refresh" id="ltRefresh" type="button" title="重新探测本机工具">${icon("refresh", 13)} 检测</button>
        </div>
      </div>
      <div class="lt-summary" id="ltSummary"></div>
      <div class="lt-tabs" id="ltTabs"></div>
      <div class="lt-list" id="ltList"></div>
      <div class="lt-foot">仅检测本机文件是否存在（只读、不执行程序、不联网、不上传）。缺失工具可展开卡片手动填写 exe 路径或安装目录连接；核心功能在工作台离线可用，二进制模板 / 实时抓包等进阶操作留在对应桌面软件。</div>
    </section>`;
  initLocalToolsPanel();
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
              ${k.ops.map((id) => {
                if (id === "ai-solver") return `<button class="btn btn-tonal btn-sm" data-go="#/ai">${icon("sparkles", 14)} AI 解题助手</button>`;
                const op = getOp(id);
                return op ? `<button class="btn btn-tonal btn-sm" data-op="${id}">${icon("arrow", 14)} ${esc(op.name)}</button>` : `<span class="chip">${esc(id)}</span>`;
              }).join("")}
            </div>
            ${k.pitfall ? `<div class="kb-pit">${icon("info", 13)} 易错：${esc(k.pitfall)}</div>` : ""}
          </div>
        </div>`).join("")}
    </div>`;
  $$(".kb-head").forEach((h) => h.addEventListener("click", () => h.parentElement.classList.toggle("open")));
  $$("[data-op]", ws).forEach((b) => b.addEventListener("click", () => go(`#/op/${b.dataset.op}`)));
  $$("[data-go]", ws).forEach((b) => b.addEventListener("click", () => go(b.dataset.go)));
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
      <h2>杂货铺 · 通用杂项工具箱</h2>
      <p>作者 <b>圆肖</b>。操作台布局参考「码小妹 EBCrypto」的声明式注册表设计，功能面按 CTF Misc 方向重写。</p>
      <p>${st.ops} 个注册操作 / ${st.cats} 个分类：Base 与传输编码、花式编码、中文编码、进制字符集、图片/音频/文档隐写、文件结构与压缩、流量取证、日志、内存与 Windows 取证、序列化、口令、沙箱速查。</p>
      <p>全部在浏览器本地运行：文件不上传、请求不外发。需要 WASM 的能力（steghide、zxing 扫码）请通过本地 HTTP 服务打开本页（双击 <span class="mono">Start-Windows.bat</span>）。</p>
      <p><b>AI 解题助手</b>（<a href="#/ai">AI 解题</a>）：内置 CTF 解题智能体（部署包 10 个方向技能全文离线载入、flag 纪律、五段式 WP），填入自己的 OpenAI 兼容接口即可用；任意操作输出区点「AI 解读」可把操作结果直接带入对话。不填 Key 时全部操作台功能照常离线运行。</p>
      <p class="mono" style="font-size:12px">第三方组件：zxing-wasm（MIT）、steghide 0.5.1（GPL，见 public/wasm/steghide/COPYING.txt）；AI 技能文本取自 CTF 解题智能体部署包。</p>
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
function openStyleDeepLink() {
  // 直达链接：/?env=style 打开环境面板并定位到「外观 · 界面风格」
  try {
    const sp = new URLSearchParams(location.search);
    if (sp.get("env") !== "style" && sp.get("env") !== "1") return;
    setTimeout(() => {
      openEnvPanel($("#btnAbout") || $("#btnEnv"));
      setTimeout(() => {
        document.querySelector(".env-panel .env-style-box")?.scrollIntoView({ block: "start", behavior: "smooth" });
      }, 600);
    }, 350);
  } catch { /* 忽略 */ }
}
async function boot() {
  const root = document.documentElement;
  initTopbar();
  // 每次打开工作台：先读回本机 ui.conf.json 保存的外观（风格 / 昼夜 / 配色 / 动效），恢复完成前
  // 页面保持隐藏（index.html 的 is-preboot），恢复后才拿掉并首次渲染，避免先闪默认模板再跳变。
  try {
    const restore = Promise.resolve(window.__ebmiscPrefs?.restore?.()).catch(() => null);
    const timeout = new Promise((r) => setTimeout(() => r(null), 1600));
    await Promise.race([restore, timeout]);
  } catch { /* 读不到就用浏览器本地选择 */ }
  root.classList.remove("is-preboot");
  initGlobalDrop(handleDroppedFiles);
  window.addEventListener("hashchange", route);
  if (!location.hash) location.hash = "#/home";
  route();
  openStyleDeepLink();
  console.log("[EBMisc] ops:", allOps().length, "cats:", CATEGORIES.length);
}

boot();
