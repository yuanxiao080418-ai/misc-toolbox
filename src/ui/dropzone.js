/*
 * dropzone.js — 全站拖拽入口（作者：圆肖）
 *
 * 职责只有三件：
 *   1) 拦截浏览器默认的「把文件当页面打开」行为（否则拖错位置就离开当前页了）
 *   2) 显示全屏提示层，让用户知道松手会发生什么
 *   3) 把拿到的 File 交给回调，由调用方决定填输入框、载入投放区还是跳转操作
 *
 * 不读文件内容、不做识别，识别在 core/dropfile.js 里。
 *
 * ── 遮罩会不会卡住的那些坑（2026-12 修复）─────────────────────────
 * 旧实现用 dragenter++ / dragleave-- 计数来开关遮罩，有三个必现漏洞：
 *   a) 具体投放区（#smartDrop / #drop1 / .op-data）在 drop 里 stopPropagation，
 *      document 冒泡阶段的全局 drop 监听根本收不到 → hide() 没被调用。
 *   b) dragleave 阶段 dataTransfer.types 常被浏览器清空，旧代码的 hasFiles()
 *      守卫会直接 return，depth 不递减，从此只增不减。
 *   c) 从资源管理器拖入时 dragend 永不触发（拖拽源不在 DOM 内），在窗口外
 *      松手也不会有 drop，没有任何事件能把遮罩关掉。
 *
 * 现在的做法不再依赖计数：
 *   · drop 在【捕获阶段】无条件 hide()，抢在所有 stopPropagation 之前执行；
 *   · dragleave 只看 relatedTarget 是否真的离开文档，不看 dataTransfer；
 *   · dragover 当心跳，超时（含拖到窗口外松手、拖到浏览器 UI 上）自动收摊；
 *   · dragend / blur / mouseleave / visibilitychange / pointerdown / Esc 兜底。
 */

let onDrop = null;
let maskEl = null;
let dragging = false;
let lastBeat = 0;       // 最近一次 dragover/dragenter 的时间戳（心跳）
let beatTimer = 0;      // 心跳看门狗
let leaveTimer = 0;     // dragleave 延迟确认
let leaveAt = 0;

const BEAT_MS = 300;    // 看门狗巡检周期
const STALE_MS = 1000;  // 多久没有 dragover 就认定拖拽已结束
                        // （规范要求 dragover 每 350ms 至少一次，1s 足够宽松）
const LEAVE_MS = 120;   // dragleave 后等这么久再确认是否真离开
                        // 页面内部移动时会紧接着来一个 dragover，取消掉即可

const ALLOWED = /^(Files|application\/x-moz-file)$/;

function ensureMask() {
  if (maskEl && maskEl.isConnected) return maskEl;
  maskEl = document.createElement("div");
  maskEl.className = "gdrop-mask";
  maskEl.id = "gdropMask";
  maskEl.innerHTML = `
    <div class="gdrop-card">
      <div class="gdrop-ico" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="34" height="34" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 16V4M7 9l5-5 5 5"/><path d="M4 15v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3"/>
        </svg>
      </div>
      <div class="gdrop-t">松手即识别</div>
      <div class="gdrop-d" id="gdropHint">自动判断文件类型，文本填进输入框，二进制跳到对应操作</div>
    </div>`;
  document.body.appendChild(maskEl);
  return maskEl;
}

/** 事件里是否带着文件。注意：dragleave/dragend 阶段不可信，别用它做守卫。 */
function hasFiles(e) {
  const dt = e.dataTransfer;
  if (!dt) return false;
  const types = dt.types ? Array.from(dt.types) : [];
  if (types.includes("Files") || types.includes("application/x-moz-file")) return true;
  if (ALLOWED.test(types.join(" "))) return true;
  try { if (dt.files && dt.files.length > 0) return true; } catch { /* Safari 不允许读 */ }
  try {
    if (dt.items && Array.from(dt.items).some((it) => it.kind === "file")) return true;
  } catch { /* 同上 */ }
  return false;
}

/** 指针是不是已经真的离开了文档（而不是在子元素之间移动） */
function leavingWindow(e) {
  if (typeof e.clientX === "number" && typeof e.clientY === "number") {
    const { clientX: x, clientY: y } = e;
    if (x <= 0 || y <= 0 || x >= window.innerWidth - 1 || y >= window.innerHeight - 1) return true;
  }
  // relatedTarget 为 null 只代表「没有下一个元素」，页面内部移动也会出现 null：
  // 单凭它不能断定离开，交给 120ms 的延迟确认（期间有 dragover 就撤销）。
  if (e.relatedTarget == null) return true;
  return !document.documentElement.contains(e.relatedTarget);
}

/** 收到可疑 dragleave：先挂起，短时间内没有 dragover 才真正关闭 */
function scheduleLeaveCheck() {
  leaveAt = Date.now();
  if (leaveTimer) return;
  leaveTimer = window.setTimeout(() => {
    leaveTimer = 0;
    if (!dragging) return;
    // 期间打点过 → 还在页面里拖，撤销
    if (lastBeat > leaveAt) return;
    hide();
  }, LEAVE_MS);
}

function cancelLeaveCheck() {
  if (leaveTimer) { window.clearTimeout(leaveTimer); leaveTimer = 0; }
}

function show() {
  dragging = true;
  lastBeat = Date.now();
  const m = ensureMask();
  m.classList.add("open");
  // 根据当前页面改写提示语
  const hint = m.querySelector("#gdropHint");
  if (hint) {
    const h = location.hash || "#/home";
    if (h.startsWith("#/op/")) hint.textContent = "文本会直接填进输入框；图片 / 压缩包等自动载入投放区";
    else if (h === "#/home") hint.textContent = "文本自动填进求解框，其他文件给出对应操作入口";
    else hint.textContent = "松手后给出识别结果与推荐操作，不会离开当前页面";
  }
  startBeat();
}

/** 关掉遮罩。幂等，可以随便多调几次。 */
function hide() {
  dragging = false;
  lastBeat = 0;
  stopBeat();
  cancelLeaveCheck();
  maskEl?.classList.remove("open");
}

function startBeat() {
  if (beatTimer) return;
  beatTimer = window.setInterval(() => {
    if (!dragging) { stopBeat(); return; }
    // 拖拽期间 dragover 会持续打点；一旦停了就说明松手了/走了，
    // 此时若 drop 或 dragleave 都没送到（常见于窗口外松手），由这里收尾。
    if (Date.now() - lastBeat > STALE_MS) hide();
  }, BEAT_MS);
}

function stopBeat() {
  if (beatTimer) { window.clearInterval(beatTimer); beatTimer = 0; }
}

/** 供具体投放区在自己的 drop 里调用（双保险，虽然捕获阶段已经兜住了） */
export function hideGlobalDrop() {
  hide();
}

/**
 * 安装全站拖拽。
 * @param {(file:File, info:{type:string})=>void} handler 松手后的处理函数
 */
export function initGlobalDrop(handler) {
  onDrop = handler;
  ensureMask();

  /* ---- 1) 捕获阶段：无论哪个元素 stopPropagation，遮罩都在这里被清掉 ----
   * 放在 capture 上还有一个好处：它先于 target 上的 preventDefault 生效，
   * 不会干扰投放区自己的 preventDefault / stopPropagation 语义。
   * 这里只负责关遮罩，不接管文件，避免与投放区重复处理。 */
  document.addEventListener("drop", hide, true);

  /* ---- 2) dragover：挡默认行为 + 打心跳 ---- */
  document.addEventListener("dragover", (e) => {
    if (dragging) { lastBeat = Date.now(); cancelLeaveCheck(); }  // 已显示时无条件续命，避免拖拽中 types 瞬变导致闪退
    if (!hasFiles(e)) return;
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
    if (!dragging) show();
    lastBeat = Date.now();
  }, false);

  /* ---- 3) dragenter：同样挡默认行为，并立刻显示 ---- */
  document.addEventListener("dragenter", (e) => {
    if (dragging) { lastBeat = Date.now(); cancelLeaveCheck(); }
    if (!hasFiles(e)) return;
    e.preventDefault();
    if (!dragging) show();
    lastBeat = Date.now();
  }, false);

  /* ---- 4) dragleave：只判断是否真的离开文档，不看 dataTransfer ---- */
  document.addEventListener("dragleave", (e) => {
    if (!dragging) return;
    if (leavingWindow(e)) scheduleLeaveCheck();
    else { lastBeat = Date.now(); cancelLeaveCheck(); }
  }, false);

  /* ---- 5) 兜底：拖拽源在窗口外时 dragend 不触发，靠这些补 ---- */
  document.addEventListener("dragend", hide, true);
  window.addEventListener("dragend", hide, true);
  window.addEventListener("blur", hide);
  window.addEventListener("mouseleave", () => { if (dragging) scheduleLeaveCheck(); });  // 指针离开窗口
  document.addEventListener("visibilitychange", () => { if (document.hidden) hide(); });
  document.addEventListener("pointerdown", () => { if (dragging) hide(); }, true);  // 拖拽结束后一点即清
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && dragging) hide(); });

  /* ---- 6) 冒泡阶段接管文件（投放区不 stopPropagation 的场合） ---- */
  document.addEventListener("drop", (e) => {
    if (!hasFiles(e)) return;
    // 投放区已经处理并阻止了冒泡时这里根本收不到；能收到就先挡默认导航
    e.preventDefault();
    hide();
    const files = [...(e.dataTransfer.files || [])];
    if (!files.length) return;
    onDrop?.(files, { type: "files" });
  }, false);

  // 防止在输入框里拖放时触发浏览器默认的「插入文件路径」行为
  ["textarea", "input"].forEach((sel) => {
    document.addEventListener("drop", (e) => {
      if (e.target.closest?.(sel)) e.preventDefault();
    }, false);
  });
}

/** 供各处共享的扩展名白名单判断 */
export function acceptsFiles(e) {
  const t = [...(e.dataTransfer?.types || [])];
  return ALLOWED.test(t.join(" ")) || t.includes("Files");
}
