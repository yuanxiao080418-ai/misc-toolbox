/* version.js — 版本号、计数规则与更新记录（左侧图标轨「环境」上方入口）
 *
 * 规则（用户 2026-12-17 约定）：
 *   基线 v1.0.0；每完成一次优化/修复（一次独立交付）末位 +1：1.0.0 → 1.0.1；
 *   累计满 10 次进位到次版本：1.0.9 → 1.1.0，以此类推（1.1.9 → 1.2.0）。
 * 维护方式：每次改动本工作台后，在 CHANGELOG 顶部追加一条，并把 VERSION 按规则 +0.0.1
 *          （满 10 次进一位），同步 index.html 品牌副标题/状态栏与 README 中的 v 显示。
 */
import { esc } from "./core/util.js";
import { icon } from "./ui/icons.js";

export const VERSION = "1.3.0";
export const VERSION_LABEL = `v${VERSION}`;
export const BASE_VERSION = "1.0.0";
export const UPDATE_COUNT = 30; // 基线 1.0.0 之后的累计小改次数（= CHANGELOG 非基线条目数）
export const VERSION_RULE =
  "每次优化/修复 +0.0.1，累计满 10 次进一位（1.0.9 → 1.1.0）；基线 v1.0.0（2026-12-14，174 操作）。";

/* 倒序：最新在上，基线在最后 */
export const CHANGELOG = [
  {
    v: "1.3.0", date: "2026-12-17", title: "每次打开工作台先读回保存的外观，首屏不闪默认模板",
    desc: "上次把外观写入 ui.conf.json 后，启动时是异步读取、边读边渲染，首屏可能先闪一下默认模板再跳回保存的风格。本次改为「先读回、再渲染」：① main.js 的 boot() 改为先 await 外观恢复（读 /api/prefs，最长等待 1.6 秒，超时或失败自动退回浏览器本地选择），恢复完成才初始化并首次渲染页面；② index.html 启动时先给 html 加 is-preboot 暂时隐藏 body，并在首屏前按 localStorage 套用风格 / 昼夜 / 动效作为兜底，恢复完成后移除该类再显示，另有 2.6 秒兜底定时器防止模块加载失败时页面一直空白；③ 恢复逻辑补上「服务端只存了风格时同时套用该模板签名主题」，并把浏览器里已有的主题选择也纳入首次迁移；④ 纯静态托管 / 服务不可达时行为不变，仍使用 localStorage。",
  },
  {
    v: "1.2.9", date: "2026-12-17", title: "外观设置保存到本机（ui.conf.json），重开自动恢复",
    desc: "界面风格 / 昼夜 / 主题配色 / 动效原本只写 localStorage，换端口（Start.py 端口被占会顺延）或换浏览器打开就回到默认风格。本次新增：① serve.mjs 与 Start.py 新增 GET /api/prefs（读取）与 POST /api/prefs（保存，字段白名单校验 style / theme / accent / motion，合并写入项目根目录 ui.conf.json，原子替换）；② 环境面板靠近顶部新增「外观 · 保存」分节：切换风格、昼夜、主题配色、动效后自动保存，状态显示「已保存到本机 ui.conf.json（时:分:秒）· 重开工作台自动恢复」，另有「立即保存外观」按钮，纯静态托管时提示仅保存在当前浏览器；③ 启动时读取 /api/prefs 并恢复（同步写回 localStorage），新端口 / 新浏览器也能恢复同一套外观；服务端尚无配置时自动把浏览器里已有的选择迁移上去；④ 一键重置程序时同时把 ui.conf.json 恢复默认，避免刷新后被读回；⑤ ui.conf.json 加入 .gitignore（本机配置）。",
  },
  {
    v: "1.2.8", date: "2026-12-17", title: "环境面板 · 界面风格直达链接",
    desc: "支持用 /?env=style（或 ?env=1）打开工作台时自动弹出左侧「环境」面板并滚动定位到「外观 · 界面风格」四套模板卡片（应急响应证据链 / SOC 作战室 / 终端 Kali·Tmux / 专业工具三窗格），无需再手点图标轨底部「环境」；不带参数时行为不变。",
  },
  {
    v: "1.2.7", date: "2026-12-17", title: "AI 设置：供应商（API 配置）卡片列表，点一下即切换",
    desc: "「AI 设置 → 模型」改为类似 CC Switch 的供应商列表：① 每个供应商独立保存名称、接口地址、API Key、模型名（存 ebmisc.ai.cfg.v1 的 providers:[{id,name,baseUrl,apiKey,model}] 与 activeProviderId），旧配置（只有顶层 baseUrl/apiKey/model）首次加载自动迁移为一个供应商并落盘；② 顶部「＋ 添加供应商」内联表单支持预设一键填充（DeepSeek / 硅基流动 / Ollama 本地 / OpenAI）、必填校验与「测试连接」，「保存并启用」后立即写入本机并把该供应商设为使用中，无需再点全局保存或重新输入；③ 列表卡片显示首字母图标、名称、接口地址、模型与 Key 状态，当前供应商带高亮边框和「使用中」标记，点其他卡片即切换并同步顶层 baseUrl/apiKey/model、侧栏「供应商」行、状态栏与后续请求，各供应商的 Key 各自保留；④ 卡片右侧可编辑、删除（删除使用中的供应商自动回落到第一个）；温度 / 最大输出 token / 代理转发收进「高级设置」折叠区，仍随全局「保存」写入。",
  },
  {
    v: "1.2.6", date: "2026-12-17", title: "AI 设置：自定义 Skills 与 MCP",
    desc: "「模型设置」升级为「AI 设置」三标签弹窗（模型 / 技能 Skills / MCP）：① 自定义 Skills 支持新建、编辑、删除、导入 SKILL.md（解析 YAML frontmatter 的 name/description）、启用与「自动注入」，保存后进入输入框技能下拉的「自定义 · 名称」并在任何方向下可追加注入（技能库同步列出与编辑入口）；② MCP 支持添加 Streamable HTTP（URL + 请求头）与 stdio（本机命令 + 参数 + 环境变量）服务器，可检测连接并获取工具清单，工具写入系统提示后由模型用 [[CALL: {\"tool\":\"mcp\",...}]] 调用；③ serve.mjs / Start.py 新增 POST /api/mcp/tools 与 /api/mcp/call（MCP JSON-RPC 客户端：initialize → tools/list 分页 → tools/call，支持 JSON / SSE 响应与会话头，stdio 子进程含超时与进程树清理）；④ 侧栏显示自定义技能与 MCP 状态，「检测连接」仅在模型标签显示。",
  },
  {
    v: "1.2.5", date: "2026-12-17", title: "补齐缺失桌面工具",
    desc: "按本地工具检查补齐 3 款缺失工具：HxD 2.5 便携部署到 隐写与其他/HxD（data/localtools.json 增加 portable 路径）、DeepSound 2.1 官方 MSI 解包部署到 隐写与其他/DeepSound 2.0、010 Editor 17.0.3 官方安装包解包部署到 D:/Reverse/010 Editor installer/010 Editor 并把 tools.conf.json 手动连接从失效的 .lnk 改为真实 exe；本地工具检查由 14/16 变为 16/16 已连接。",
  },
  {
    v: "1.2.4", date: "2026-12-17", title: "本地工具检查字号放大",
    desc: "放大「本地工具检查」独立页的全部字号与控件尺寸：卡片标题 13.5 → 15px、展开区正文 12 → 13.5px（行高 1.72）、角色标题 11.8 → 13.8px、官网链接 10 → 12.5px、路径 10.5 → 12px、快捷说明 11.6 → 13.2px、核心替代按钮 11 → 12.8px（高 26 → 31px）、进阶边界 11.2 → 13px；页头标题 18 → 20px、副标题 12 → 13px、统计 / 标签 / 页脚同步放大，双列布局与 ≤820px 单列规则不变。",
  },
  {
    v: "1.2.3", date: "2026-12-17", title: "本地工具检查独立成页",
    desc: "把「本地工具检查」从工具索引右侧内嵌面板改为独立页面 #/localtools：顶栏导航在「工具索引」右侧新增「本地工具检查」入口，独立页采用双列卡片布局（≤820px 单列），工具索引恢复单列 44 条目录并保留前往入口；AI 页面跳转白名单同步支持 #/localtools。",
  },
  {
    v: "1.2.2", date: "2026-12-17", title: "工具下载网址",
    desc: "工具索引每个工具名下方新增下载网址（36 个有官方 / 发布页的工具为可点击外链，8 个随盘自带脚本标注无官方下载页）；44 条工具全部补齐 url 字段；右侧「本地工具检查」卡片展开新增「官网 / 下载」链接，并修正 CTF-NetA / ToolsFx / DeepSound / QR Research 的失效或错误官网地址；网址支持搜索匹配。",
  },
  {
    v: "1.2.1", date: "2026-12-17", title: "工具索引右侧面板常驻",
    desc: "修正工具索引在中等/较窄窗口（原 ≤1120px 断点）把「本地工具检查」挤到目录下方的问题：面板改为随宽度收缩的右侧列（352 → 316 → 296 → 244px），目录表格在自身容器内横向滚动；仅在 ≤600px 的极窄屏才上下堆叠，预览分栏下左右布局保持稳定。",
  },
  {
    v: "1.2.0", date: "2026-12-17", title: "本地工具检查与核心替代",
    desc: "工具索引右侧新增「本地工具检查」：serve.mjs / Start.py 的 /api/localtools 只读探测本机 16 款基础解题工具（010 Editor / Wireshark / Stegsolve / CyberChef / Audacity / 7-Zip / exiftool / pngcheck / Volatility 3 / FTK Imager / QR Research / DeepSound / HxD / CTF-NetA / ToolsFx / 随波逐流），展示用途、快捷说明、核心替代 op 与进阶边界；缺失工具可手动连接并写入 tools.conf.json；新增十六进制字节修补 hex-patch（操作总数 194）；四套界面风格同步适配。",
  },
  {
    v: "1.1.9", date: "2026-12-17", title: "AI 调用本地工作台",
    desc: "AI 解题助手新增本地工作台工具：模型在回复中输出 [[CALL: {...}]] 即可调用 run（85 个文本类操作）/ auto（一键求解）/ search（操作库 + 套路手册）/ evidence（读证据链）/ open（打开页面），本机浏览器执行并把真实结果回传续答（每轮 ≤3 条、最多自动续答 4 轮；失败 / 参数越界 / JSON 写坏都回传修正）；回复下方显示可展开的调用卡片；会话持久化 calls；修复刷新后证据链未从 localStorage 恢复的问题。",
  },
  {
    v: "1.1.8", date: "2026-12-17", title: "AI 历史会话自动保存",
    desc: "AI 解题助手改为多会话历史：按首条提问自动命名并保存到本机 localStorage（上限 30 会话 × 60 条），侧栏「历史会话」可新建、切回继续追问、单项删除；旧版单会话自动迁移，刷新 / 重开浏览器后仍在。",
  },
  {
    v: "1.1.7", date: "2026-12-17", title: "版本规则与更新记录入口",
    desc: "按「每次小改 +0.0.1、满 10 次进位」重算版本号为 v1.1.7；左侧图标轨「环境」上方新增版本按钮，点开即查看完整更新记录。",
  },
  {
    v: "1.1.6", date: "2026-12-17", title: "工具品牌统一",
    desc: "名称统一为「杂货铺 · 通用杂项工具箱」：浏览器标签页、顶栏品牌、关于弹窗与底部状态栏同步更新。",
  },
  {
    v: "1.1.5", date: "2026-12-17", title: "左侧图标轨放大",
    desc: "图标 17 → 22px、按钮 44 → 56px、轨道 58 → 68px，底部版本与「环境」入口同步放大。",
  },
  {
    v: "1.1.4", date: "2026-12-17", title: "四套界面风格可切换",
    desc: "ir（应急响应证据链）/ soc（SOC 作战室）/ kali（终端 Kali·Tmux）/ analyst（专业工具三窗格）四套模板级风格全部落地；入口在环境面板「外观 · 界面风格」，切换自动套用签名昼夜主题并持久化。",
  },
  {
    v: "1.1.3", date: "2026-12-17", title: "界面改版：应急响应证据链",
    desc: "指挥板首页（任务流时间线 / FLAG 判定卡 / 证据链表）、工单式操作台（OP 编号 / 判定条 / 动作条）、操作库 #/ops 与底部状态栏整体改版。",
  },
  {
    v: "1.1.2", date: "2026-12-17", title: "全部脚本能力内置",
    desc: "scriptsnative.js 新增 12 个浏览器原生操作，桌面 Misc 39/39 脚本能力全部内置，不再依赖本机 Python；操作总数 193。",
  },
  {
    v: "1.1.1", date: "2026-12-17", title: "AI 接入 ctf-skills 技能库",
    desc: "11 个技能 SKILL.md 与 105 份参考文档按需载入，自动分诊注入、[[LOAD]] 自动续答；新增技能库弹窗与参考文档侧栏。",
  },
  {
    v: "1.1.0", date: "2026-12-17", title: "AI 解题助手",
    desc: "新增 #/ai 页面与 /api/ai/chat 代理（serve.mjs / Start.py），OpenAI 兼容接口、流式 SSE，操作页「AI 解读」带入上下文。",
  },
  {
    v: "1.0.9", date: "2026-12-17", title: "流量一把梭并入情报速览",
    desc: "pcap-autopilot 首段展示 pcap-intel 五节情报并计入总评；确立「新解题能力实时接入一把梭 / 一键解题」维护约定。",
  },
  {
    v: "1.0.8", date: "2026-12-17", title: "流量情报速览 pcap-intel",
    desc: "新增情报速览页面：网址含义、入侵涉及文件地址、工具与攻击手法、口令凭据、更多情报（flag / 命令回显 / DNS / SNI / 主机汇总）。",
  },
  {
    v: "1.0.7", date: "2026-12-15", title: "摩斯点划二进制变种",
    desc: "摩斯解码自动回退点=1 / 划=0 的二进制变种，标准摩斯行为不变。",
  },
  {
    v: "1.0.6", date: "2026-12-15", title: "内置 MP3Stego 提取",
    desc: "新增 mp3stego-extract：纯 JS SHA-1 / DES / 3DES 与 62 口令字典，拖入 MP3 自动提取隐藏文件与 flag，已接入一键音频链。",
  },
  {
    v: "1.0.5", date: "2026-12-15", title: "ZIP 加密自动爆破入口",
    desc: "新增 zip-auto-crack：明文直接解压、伪加密自动修复、ZipCrypto / AES 依次字典与掩码爆破，接入拖入推荐与一键链。",
  },
  {
    v: "1.0.4", date: "2026-12-15", title: "ZIP 真加密自动爆破",
    desc: "修正 ZipCrypto bit3 校验字节，新增解密复核与掩码爆破；7-Zip WASM 分批重建 worker 解决连续调用堆损坏。",
  },
  {
    v: "1.0.3", date: "2026-12-15", title: "ZIP 伪加密带校验修复",
    desc: "只清可验证解开的条目、支持只改中央目录 / 本地头 / 双改，并可剥离 12 字节假加密头；真加密与 AES 原样保留。",
  },
  {
    v: "1.0.2", date: "2026-12-14", title: "内存镜像误判修复",
    desc: "内存雕刻增加假头校验（剔除 206MB 假 PNG）、字符串快筛不再 5000 条早停，512MB 镜像成功取到真 ssh 私钥。",
  },
  {
    v: "1.0.1", date: "2026-12-14", title: "所有功能内置",
    desc: "随包内置便携 Python 3.12 与 7-Zip WASM 引擎，RAR / 7z / AES 加密包可在浏览器内自动解包与爆破。",
  },
  {
    v: "1.0.0", date: "2026-12-14", title: "初版基线", base: true,
    desc: "174 个操作 / 23 个分类 / 分方向一键解题中枢；纯前端零外发，含环境面板、全站拖入识别与编码 / 流量 / 取证等基础能力。",
  },
];

let maskEl = null;
let onEsc = null;

function closeChangelog() {
  if (maskEl) { maskEl.remove(); maskEl = null; }
  if (onEsc) { document.removeEventListener("keydown", onEsc, true); onEsc = null; }
}

/** 打开「版本更新记录」弹窗（挂到 body，独立于路由；Esc / 点遮罩 / 关闭按钮均可关闭）。 */
export function openChangelog() {
  closeChangelog();
  const mask = document.createElement("div");
  mask.className = "modal-mask ver-mask open";
  mask.id = "verMask";

  const items = CHANGELOG.map((e, i) => `
    <article class="ver-item${i === 0 ? " is-new" : ""}${e.base ? " is-base" : ""}">
      <div class="ver-l">
        <span class="ver-no">v${esc(e.v)}</span>
        <span class="ver-date">${esc(e.date)}</span>
        ${e.base ? '<span class="ver-tag">基线</span>' : i === 0 ? '<span class="ver-tag">当前</span>' : ""}
      </div>
      <div class="ver-c">
        <div class="ver-title">${esc(e.title)}</div>
        <div class="ver-desc">${esc(e.desc)}</div>
      </div>
    </article>`).join("");

  mask.innerHTML = `
    <div class="modal ver-modal" role="dialog" aria-modal="true" aria-label="版本更新记录">
      <div class="ver-head">
        <div>
          <h2>版本更新记录</h2>
          <div class="ver-sub">CHANGELOG · ${UPDATE_COUNT} 次更新 · 基线 v${esc(BASE_VERSION)}</div>
        </div>
        <div class="ver-cur"><span>当前版本</span><b>${esc(VERSION_LABEL)}</b>
          <button class="ver-x" id="verClose" type="button" title="关闭" aria-label="关闭">${icon("close", 16)}</button>
        </div>
      </div>
      <div class="ver-rule">
        计数规则：<b>每次优化 / 修复（一次独立交付）+0.0.1，累计满 10 次进一位</b>（<code>1.0.9 → 1.1.0</code>）。
        当前自 v${esc(BASE_VERSION)} 起已累计 <b>${UPDATE_COUNT}</b> 次小改，按规则为 <code>v${esc(VERSION)}</code>。
      </div>
      <div class="ver-list">${items}</div>
      <div class="ver-foot">每次改动工作台：src/version.js 顶部追加记录 → VERSION 末位 +1（满 10 进位）→ 同步顶栏 / 状态栏版本号。</div>
    </div>`;

  document.body.appendChild(mask);
  maskEl = mask;

  mask.addEventListener("click", (e) => { if (e.target === mask) closeChangelog(); });
  mask.querySelector("#verClose")?.addEventListener("click", closeChangelog);
  onEsc = (e) => { if (e.key === "Escape") { e.stopPropagation(); closeChangelog(); } };
  document.addEventListener("keydown", onEsc, true);
  mask.querySelector("#verClose")?.focus?.();
}
