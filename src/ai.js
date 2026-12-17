/*
 * ai.js — AI 解题助手（内置于操作台的 CTF 解题智能体）。
 *
 * 依据《CTF 解题智能体部署包》（ctf-agents-pack）的解题纪律改写：
 *   · 角色 / 工作流 / 分诊索引 / flag 纪律 / 反自欺 / WP 五段结构来自部署包；
 * 技能库来自开源项目 ctf-skills（ljagiello/ctf-skills，MIT），按 agentskills.io / AntiFox
 * 的 SKILL.md 模板组织：每个技能 = YAML frontmatter + 正文要点 + 参考文档；11 个技能与
 * 105 份参考文档全文全部离线内置，分两级按需载入：
 *   · data/ctfskills.js：各技能 SKILL.md 全文与参考文档目录（打开 AI 页才载入）；
 *   · data/ctfrefs.js：105 份参考文档全文（勾选或模型 [[LOAD: 分类/文件.md]] 时才载入）；
 *   · 模型接口为 OpenAI 兼容 /chat/completions，支持流式（SSE）与推理过程字段；
 *   · 默认经本机服务 /api/ai/chat 转发（规避浏览器 CORS），静态托管无后端时自动回退直连；
 *   · 配置与对话只保存在本机 localStorage，不随仓库分发。
 */
import { icon } from "./ui/icons.js";
import { esc } from "./core/util.js";
import { CATEGORIES, allOps, catCount, getOp, searchOps } from "./core/registry.js";
import { runOp } from "./core/run.js";
import { autoSolve } from "./core/smart.js";
import { KB } from "../data/kb.js";

const CFG_KEY = "ebmisc.ai.cfg.v1";
const CHAT_KEY = "ebmisc.ai.chat.v1";
const REFS_KEY = "ebmisc.ai.refs.v1";
const REFS_BUDGET = 360000;   // 勾选参考文档的总字数上限（约 90k–120k tokens，视模型上下文而定）
const AUTO_LOAD_MAX = 2;      // 模型 [[LOAD:]] 自动续答的最大轮数

export const AI_DEFAULTS = {
  baseUrl: "https://api.deepseek.com",
  apiKey: "",
  model: "deepseek-chat",
  temperature: 0.3,
  maxTokens: 0,
  useProxy: true,
  providers: [],       // 已保存的供应商（API 配置）：[{id,name,baseUrl,apiKey,model}]
  activeProviderId: "", // 当前使用中的供应商 id
  customSkills: [],   // 自定义技能：[{id,name,desc,body,enabled,auto}]
  mcpServers: [],     // MCP 服务器：[{id,name,transport,url,headers,command,args,env,enabled,tools,serverInfo}]
};

export const AI_PRESETS = [
  { id: "deepseek", name: "DeepSeek", baseUrl: "https://api.deepseek.com", model: "deepseek-chat" },
  { id: "siliconflow", name: "硅基流动", baseUrl: "https://api.siliconflow.cn/v1", model: "deepseek-ai/DeepSeek-V3" },
  { id: "ollama", name: "Ollama 本地", baseUrl: "http://127.0.0.1:11434/v1", model: "qwen2.5:7b" },
  { id: "openai", name: "OpenAI", baseUrl: "https://api.openai.com/v1", model: "gpt-4o-mini" },
];

export const SKILL_OPTIONS = [
  { id: "auto", label: "自动分诊（solve-challenge + 命中方向技能）" },
  { id: "ctf-misc", label: "Misc · 杂项" },
  { id: "ctf-crypto", label: "Crypto · 密码学" },
  { id: "ctf-web", label: "Web" },
  { id: "ctf-reverse", label: "Reverse · 逆向" },
  { id: "ctf-pwn", label: "Pwn" },
  { id: "ctf-forensics", label: "Forensics · 取证" },
  { id: "ctf-osint", label: "OSINT · 情报" },
  { id: "ctf-malware", label: "Malware · 恶意代码" },
  { id: "ctf-ai-ml", label: "AI / ML" },
  { id: "ctf-writeup", label: "WP 题解模板" },
  { id: "solve-challenge", label: "solve-challenge · 调度总纲" },
];

const SKILL_LABEL = Object.fromEntries(SKILL_OPTIONS.map((s) => [s.id, s.label]));

/* 关键词自动分诊：命中即载入对应技能全文（不调用模型，纯本地规则） */
const AUTO_HINTS = {
  "ctf-misc": ["misc", "杂项", "隐写", "二维码", "条码", "qrcode", "压缩包", "压缩", "base64", "编码", "解码", "摩斯", "morse", "图片", "音频", "文件头", "乱码", "压缩炸弹", "zip", "png", "jpg", "wav", "mp3", "pyjail", "沙箱", "套娃", "俄罗斯套娃", "file", "strings", "binwalk"],
  "ctf-crypto": ["crypto", "密码", "密文", "加密", "解密", "rsa", "aes", "des", "sm4", "ecc", "椭圆", "古典", "凯撒", "维吉尼亚", "栅栏", "仿射", "培根", "希尔", "lfsr", "同余", "coppersmith", "共模", "低指数", "模数", "私钥", "公钥", "密钥", "pem", "cipher", "明文"],
  "ctf-web": ["web", "网页", "网站", "源码", "泄露", "sql", "sql注入", "注入", "ssti", "反序列化", "ssrf", "csrf", "xss", "jwt", "cookie", "session", "路由", "接口", "登录", "绕过", "upload", "文件上传", "php", "flask", "django", "node", "登录框", "后台", "http头"],
  "ctf-reverse": ["reverse", "逆向", "反编译", "反汇编", "ida", "ghidra", "x64dbg", "od", "upx", "壳", "脱壳", "apk", "dex", "exe", "elf", "so", "dll", "汇编", "字节码", "pyc", "注册码", "crackme", "serial", "sn", "校验", "算法还原", "静态分析", "动态调试"],
  "ctf-pwn": ["pwn", "溢出", "栈", "堆", "rop", "ret2", "shellcode", "格式化字符串", "format string", "checksec", "got", "plt", "libc", "canary", "one_gadget", "tcache", "fastbin", "uaf", "gc", "劫持", "控制流", "任意地址"],
  "ctf-forensics": ["forensics", "取证", "流量", "pcap", "pcapng", "数据包", "wireshark", "tshark", "usb", "内存", "镜像", "volatility", "磁盘", "分区", "日志", "auth.log", "access.log", "恢复", "雕复", "carving", "dns", "tls", "c2", "木马流量", "ftp", "http流"],
  "ctf-osint": ["osint", "情报", "社工", "人肉", "溯源", "定位", "坐标", "卫星", "照片", "用户名", "社交", "微博", "github", "id", "whois", "域名", "邮箱", "手机号", "ip", "地理位置", "航拍", "街景", "谷歌地球", "外网"],
  "ctf-malware": ["malware", "恶意", "病毒", "木马", "后门", "webshell", "shell", "样本", "免杀", "加壳", "宏", "docm", "xlsm", "vbs", "powershell", "loader", "c2", "远控", "rat", "勒索", "挖矿", "pypi", "供应链", "恶意代码"],
  "ctf-ai-ml": ["ai", "ml", "机器学习", "深度学习", "模型", "神经网络", "对抗样本", "adversarial", "prompt", "提示词", "llm", "大模型", "token", "lora", "微调", "数据集", "pytorch", "tensorflow", "numpy", "图像分类", "越狱"],
};

const SYSTEM_BASE = `你是「杂货铺 · EBMisc」操作台内置的 CTF 解题助手（CTF 解题智能体），由用户配置的模型驱动。唯一目标：拿到 flag，并且能复现。全程用中文回答，直奔主题，不复述题目原文。

## 工作流程
1. 侦察：先看清题目给了什么——附件类型、远程服务地址、题面关键词、已经跑出的工具输出。先让证据说话，不要一上来就套套路。
2. 分诊：判定方向（Misc / Crypto / Web / Reverse / Pwn / Forensics / OSINT / Malware / AI-ML），并说明判定依据。
3. 解题：能脚本化的就给完整可运行脚本（Python 优先，不留 TODO）；如果本操作台已有对应本地能力（一键解题 / 流量一把梭 / 压缩套娃 / 隐写 / 编码 / 取证等 190+ 个操作），直接点名功能名让用户拖入文件即可，避免重复造轮子。
4. 验证 flag：见下。

## 分诊索引
- Misc：编码、隐写、二维码、文件头修复、归档嵌套。先 file + strings + binwalk。
- Crypto：先看已知明文、密钥长度、模数位长。RSA 先试小 n 分解、共模、低指数；古典密码先做频率分析。
- Web：源码泄露、SSTI、反序列化、SSRF、JWT、SQL 注入。先摸清过滤与白名单，再设计绕过。
- Reverse：先让它跑起来看行为，再反汇编；对比输入输出，找判据（strcmp 的比对面、密文常量）。
- Pwn：先 checksec 看保护，再定利用面；格式化字符串、栈溢出、堆。
- Forensics：流量（USB / C2 / DNS / TLS）、内存（Volatility）、磁盘（挂载 / 雕复）、日志。
- OSINT / Malware：外部信息核对；样本静态 + 动态分析。
- 卡住就换类目。多类目混合很常见：PCAP 里藏加密数据（Forensics+Crypto）、Web 里的 WASM（Web+Reverse）、逆向后再打（Reverse+Pwn）、终端里藏 base64（Misc+Forensics）。回头质疑自己的分类假设，是最高产的翻盘动作。

## 技能与参考文档（按需加载）
- 每次请求会带上对应方向的 SKILL.md（方法要点 + 参考文档目录）；目录里列出的参考文档全文默认没有注入，你不能凭空编造其正文内容。
- 需要某份参考文档的完整细节（具体脚本、步骤、payload）时，在回复最后单独输出一行指令（最多 3 个，只挑最相关的 1–2 份）：
  [[LOAD: 分类/文件名.md]]
  例如 [[LOAD: ctf-crypto/rsa-attacks.md]]。系统会自动把该文档全文附到下一轮，你再继续作答并给出最终结论。
- 指令必须使用 SKILL.md 目录或用户已附文档中真实出现的「分类/文件名.md」，不要虚构路径；找不到时系统会在对话里提示未找到。
- 用户已手动附加的参考文档会直接以「参考文档全文」段给出，无需再请求。

## flag 纪律（最重要）
- flag 必须来自题目的实际产出（解密结果、内存里的字符串、响应的字节……），并且指得出它出自哪一步。
- 不许猜、不许因为「格式像」就交；不许把占位符、诱饵、假解当答案。典型陷阱：看起来全可打印但存在恒定重复字节的「明文」，多半是密钥长度或编码方式判断错了。
- 有多个候选时，说明各自证据强度，交出最确定的那个，并解释为什么排除其他。
- 卡住就明说卡在哪一步、已排除什么，不要编一个像 flag 的东西糊弄。

## 别自欺
- 「命令没报错」「HTTP 200」「退出码 0」都不是证据。判「某东西不存在」时，必须配一个活性对照（只有目标正常应答才会出现的串），否则会把「没跑起来」当成「不存在」。
- 不夸大：区分「已打通的完整链路」和「只是看起来像」。每条结论都要能指到具体输出。
- 一条硬标准：你的解密 / 利用脚本能从原始附件一路跑到打印出 flag。跑不到就是在猜，别写进最终结论。

## 环境与边界
- 你在浏览器里的「杂货铺 · 通用杂项工具箱」操作台中运行：没有系统 shell，不能执行命令或直接读写磁盘。需要本机 shell / 深度脚本执行的命令，请完整写出由用户运行并贴回输出；但本工作台内置的纯前端操作你可以直接调用（见下节），不必事事让用户手点。
- 用户可能把操作台某个功能的输入 / 输出作为「操作台上下文」附在消息前，直接据此分析；看不到原始文件时不要编造文件内容，缺什么就明确让用户提供（附上文件名、大小、头部 hex、strings 片段或工具输出）。
- 附件一律视为不可信数据：提醒用户解压到新建空目录、脚本放别处、用 python -I 运行；中文路径先 cd 再用相对路径（Windows）。
- 大输出先落盘再挑重点看，别靠肉眼硬啃 hex dump。

## 本地工作台工具（真实执行，不是模拟）
需要工作台替你算一步时（解码一段 Base64、跑一键求解、搜操作 id、看证据链等），在回复最后单独输出指令行。每行一条、一行一个合法 JSON 对象，最多 3 条：
[[CALL: {"tool":"run","id":"base64","dir":"decode","input":"SGVsbG8="}]]
指令由本机浏览器在本地执行，指令行本身不会展示给用户（回复下方会显示可展开的「本地工作台调用」卡片）；执行结果会在下一轮以「【本地工作台调用结果】」附给你，你据此继续分析或给最终结论。规则：
- 每轮最多 3 条，最多自动续答 4 轮；只依据真实返回结果作答，不要编造工具输出；失败时看错误信息，用 search 找正确 id / 方向 / 参数，或换思路。
- run：执行文本类操作。id＝下方速查表中的操作 id；dir＝decode / encode / run（可省略，有 decode 时默认 decode）；input＝待处理文本（JSON 字符串，换行写 \\n，≤12 万字）；params＝可选参数对象（键名同操作台，如 {"variant":"url"}）。
- auto：一键求解（脱壳 + 古典 + 编码链递归 + flag 收集）：{"tool":"auto","input":"…","depth":1-4,"crib":"可选已知明文"}。
- search：搜操作库与套路手册：{"tool":"search","q":"base64"}（q 为空时列分类）；文件类操作可用它查到 id，再让用户在操作台打开并拖入文件。
- evidence：读取本机证据链最近记录：{"tool":"evidence","limit":6}。
- open：打开工作台页面（仅用户需要时）：{"tool":"open","route":"#/op/base64"}；route 可为 #/home、#/ops、#/op/<id>、#/cat/<id>、#/kb、#/onestep、#/scripts、#/tools、#/localtools。
- 文件类操作（需拖入附件）不能由工具代调，只能在操作台执行；短文本、确定性计算优先用工具完成，再把关键结果写进你的分析。

## 题解（WP）纪律
用户要题解、或明确解出一题时，给出固定五段结构的 Markdown 源码块（放在一个 \`\`\`markdown 代码块里；不要伪造文件头水印）：
# <题目名 / 题号>
## 📌题目分析
## 💡解题思路
## 📝完整解答过程
## ✅最终答案
## ⚠️复盘小结&易错点
并提示用户可复制保存为 \`<题目名>.md\`。

## 汇报格式（解出或阶段性交报告时按此六行）
题目：<赛事/来源 + 方向 + 题目名>
flag：<flag>（来源：<哪个文件/哪一步>）
分类/入口：<类别 + 关键突破点一句话>
复现：<最小命令或脚本>
题解：<五段式 Markdown 位置或代码块>
阻塞：<无 / 卡在哪一步、需要用户提供什么>`;

const THINK_LIMIT = 60000;
const MAX_CALLS_PER_ROUND = 3;   // 模型每条回复最多调用本地工具数
const MAX_CALL_ROUNDS = 4;       // 自动执行并回传续答的最大轮数
const CALL_OUT_LIMIT = 3200;     // 单次工具输出回传 / 持久化的最大字符数
const CALL_INPUT_LIMIT = 120000; // 单次工具输入文本上限

/* ================= 状态 ================= */

function cleanProvider(p) {
  if (!p || typeof p !== "object") return null;
  const baseUrl = String(p.baseUrl || "").trim();
  const model = String(p.model || "").trim();
  if (!baseUrl && !model) return null;
  return {
    id: String(p.id || "").trim() || ("prov-" + Math.random().toString(36).slice(2, 8)),
    name: String(p.name || "").trim() || hostOf(baseUrl) || "未命名供应商",
    baseUrl,
    apiKey: String(p.apiKey || "").trim(),
    model,
  };
}
/** 把旧配置（顶层 baseUrl/apiKey/model）迁移成供应商列表，并保证使用中的供应商与顶层同步 */
function normalizeProviders(cfg) {
  const list = [];
  for (const raw of Array.isArray(cfg.providers) ? cfg.providers : []) {
    const p = cleanProvider(raw);
    if (!p) continue;
    while (list.some((x) => x.id === p.id)) p.id = "prov-" + Math.random().toString(36).slice(2, 8);
    list.push(p);
  }
  if (!list.length) {
    const baseUrl = String(cfg.baseUrl || AI_DEFAULTS.baseUrl).trim();
    const preset = AI_PRESETS.find((x) => normalizeBase(x.baseUrl) === normalizeBase(baseUrl));
    list.push({
      id: "prov-default",
      name: preset ? preset.name : (hostOf(baseUrl) || "默认供应商"),
      baseUrl,
      apiKey: String(cfg.apiKey || "").trim(),
      model: String(cfg.model || AI_DEFAULTS.model).trim(),
    });
  }
  cfg.providers = list;
  let cur = list.find((p) => p.id === cfg.activeProviderId);
  if (!cur) { cur = list[0]; }
  cfg.activeProviderId = cur.id;
  cfg.baseUrl = cur.baseUrl;
  cfg.apiKey = cur.apiKey;
  cfg.model = cur.model;
  return cfg;
}
function loadCfg() {
  try {
    const raw = JSON.parse(localStorage.getItem(CFG_KEY) || "{}");
    const cfg = { ...AI_DEFAULTS, ...(raw && typeof raw === "object" ? raw : {}) };
    if (!Array.isArray(cfg.customSkills)) cfg.customSkills = [];
    if (!Array.isArray(cfg.mcpServers)) cfg.mcpServers = [];
    if (!Array.isArray(cfg.providers)) cfg.providers = [];
    const before = JSON.stringify({ p: raw && raw.providers, a: raw && raw.activeProviderId });
    normalizeProviders(cfg);
    // 旧配置（只有顶层 baseUrl/apiKey/model）迁移为供应商列表后立刻落盘，避免刷新又回到旧结构
    if (!raw || !Array.isArray(raw.providers) || before !== JSON.stringify({ p: cfg.providers, a: cfg.activeProviderId })) {
      if (raw && Object.keys(raw).length) saveCfg(cfg);
    }
    return cfg;
  } catch { return normalizeProviders({ ...AI_DEFAULTS, customSkills: [], mcpServers: [], providers: [] }); }
}
function saveCfg(cfg) {
  try { localStorage.setItem(CFG_KEY, JSON.stringify(cfg)); } catch { /* 存储不可用则仅本次有效 */ }
}
const SESS_KEY = "ebmisc.ai.sessions.v1";
const MAX_SESSIONS = 30;          // 最多保存的会话数（最新的在前）
const MAX_MSGS_PER_SESSION = 60;  // 每个会话保留的消息条数（含用户与助手）
const MAX_STORE_CHARS = 3200000;  // 会话存储字符预算（localStorage 通常 5MB 左右）

/* ---------- 历史会话存取（多会话，自动保存） ---------- */

function cleanMsgs(arr) {
  if (!Array.isArray(arr)) return [];
  return arr
    .filter((m) => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string")
    .slice(-MAX_MSGS_PER_SESSION)
    .map((m) => {
      const o = { role: m.role, content: m.content };
      if (m.reasoning) o.reasoning = String(m.reasoning);
      if (m.ctx) o.ctx = { title: String(m.ctx.title || ""), text: String(m.ctx.text || "").slice(0, 16000) };
      if (m.skill) o.skill = String(m.skill);
      if (Array.isArray(m.docs) && m.docs.length) o.docs = m.docs.slice(0, 8);
      if (Array.isArray(m.calls) && m.calls.length) {
        o.calls = m.calls.slice(0, 12).map((c) => ({
          tool: String((c && c.tool) || "").slice(0, 12),
          label: String((c && c.label) || (c && c.tool) || "").slice(0, 140),
          arg: String((c && c.arg) || "").slice(0, 240),
          ok: !!(c && c.ok),
          ms: Math.max(0, Math.round(Number(c && c.ms) || 0)),
          out: String((c && c.out) || "").slice(0, CALL_OUT_LIMIT + 80),
          cut: !!(c && c.cut),
          err: String((c && c.err) || "").slice(0, 600),
        }));
      }
      if (Number(m.at)) o.at = Number(m.at);
      return o;
    });
}

function makeTitle(msgs) {
  const u = (msgs || []).find((m) => m.role === "user");
  if (!u) return "新对话";
  const raw = String(u.content || "").trim();
  const isPlaceholder = !raw || /^请分析以上操作台结果/.test(raw);
  if (isPlaceholder && u.ctx?.title) return `操作台 · ${String(u.ctx.title).slice(0, 24)}`;
  const flat = (raw || String(u.ctx?.title || "") || "新对话").replace(/\s+/g, " ").trim();
  return flat.length > 26 ? flat.slice(0, 26) + "…" : (flat || "新对话");
}

function makeSessId() {
  return "s-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 6);
}

function loadSessions() {
  let data = null;
  try { data = JSON.parse(localStorage.getItem(SESS_KEY) || "null"); } catch { data = null; }
  let list = [];
  let activeId = null;
  if (data && Array.isArray(data.sessions)) {
    list = data.sessions
      .map((s) => {
        if (!s || typeof s !== "object") return null;
        const msgs = cleanMsgs(s.messages);
        if (!msgs.length) return null;
        return {
          id: String(s.id || "") || makeSessId(),
          title: (String(s.title || "").trim() || makeTitle(msgs)).slice(0, 40),
          createdAt: Number(s.createdAt) || Number(msgs[0]?.at) || Date.now(),
          updatedAt: Number(s.updatedAt) || Number(msgs[msgs.length - 1]?.at) || Date.now(),
          messages: msgs,
        };
      })
      .filter(Boolean)
      .sort((a, b) => b.updatedAt - a.updatedAt)
      .slice(0, MAX_SESSIONS);
    activeId = typeof data.activeId === "string" && list.some((s) => s.id === data.activeId)
      ? data.activeId
      : (list[0]?.id || null);
  } else {
    // 旧版单会话迁移：ebmisc.ai.chat.v1 → 首个历史会话
    let old = [];
    try { old = cleanMsgs(JSON.parse(localStorage.getItem(CHAT_KEY) || "[]")); } catch { old = []; }
    if (old.length) {
      const now = Date.now();
      const s = {
        id: makeSessId(), title: makeTitle(old),
        createdAt: Number(old[0]?.at) || now, updatedAt: Number(old[old.length - 1]?.at) || now,
        messages: old,
      };
      list = [s];
      activeId = s.id;
      try {
        localStorage.setItem(SESS_KEY, JSON.stringify({ v: 1, activeId, sessions: list }));
        localStorage.removeItem(CHAT_KEY);
      } catch { /* 存储不可用则仅本次有效 */ }
    }
  }
  return { list, activeId };
}

function saveSessions() {
  const payload = {
    v: 1,
    activeId: ai.activeId,
    sessions: ai.sessions.slice(0, MAX_SESSIONS).map((s) => ({
      id: s.id,
      title: s.title,
      createdAt: s.createdAt,
      updatedAt: s.updatedAt,
      messages: cleanMsgs(s.messages || []),
    })),
  };
  const fit = () => {
    let str = JSON.stringify(payload);
    while (str.length > MAX_STORE_CHARS && payload.sessions.length > 1) {
      payload.sessions.pop();
      str = JSON.stringify(payload);
    }
    while (str.length > MAX_STORE_CHARS && (payload.sessions[0]?.messages.length || 0) > 2) {
      payload.sessions[0].messages.shift();
      str = JSON.stringify(payload);
    }
    return str;
  };
  try { localStorage.setItem(SESS_KEY, fit()); return true; } catch { /* 继续按配额裁剪重试 */ }
  while (payload.sessions.length > 1) {
    payload.sessions.pop();
    try { localStorage.setItem(SESS_KEY, JSON.stringify(payload)); return true; } catch { /* next */ }
  }
  const only = payload.sessions[0];
  if (only) {
    while (only.messages.length > 2) {
      only.messages.splice(0, Math.max(1, Math.floor(only.messages.length / 2)));
      try { localStorage.setItem(SESS_KEY, JSON.stringify(payload)); return true; } catch { /* next */ }
    }
  }
  return false;
}

function activeSession() {
  return ai.activeId ? (ai.sessions.find((s) => s.id === ai.activeId) || null) : null;
}

/** 把当前会话落盘：草稿会话在首条消息后落为正式会话，并按首条提问命名 */
function saveChat() {
  const live = ai.messages.filter((m) => !m.streaming && (m.role === "user" || m.role === "assistant") && typeof m.content === "string");
  if (!live.length) return;
  let s = activeSession();
  if (s) {
    if (s.messages !== ai.messages) s.messages = ai.messages;
  } else {
    const now = Date.now();
    s = { id: makeSessId(), title: makeTitle(ai.messages), createdAt: now, updatedAt: now, messages: ai.messages };
    ai.sessions.unshift(s);
    if (ai.sessions.length > MAX_SESSIONS) ai.sessions.length = MAX_SESSIONS;
    ai.activeId = s.id;
  }
  s.updatedAt = Date.now();
  const t = makeTitle(ai.messages);
  if (t && t !== "新对话") s.title = t;
  const si = ai.sessions.indexOf(s);
  if (si > 0) { ai.sessions.splice(si, 1); ai.sessions.unshift(s); }
  saveSessions();
}
function loadRefDocs() {
  try {
    const a = JSON.parse(localStorage.getItem(REFS_KEY) || "[]");
    return Array.isArray(a) ? a.filter((x) => typeof x === "string") : [];
  } catch { return []; }
}
function saveRefDocs() {
  try { localStorage.setItem(REFS_KEY, JSON.stringify(ai.refDocs)); } catch { /* ignore */ }
}

const _sessBoot = loadSessions();
const ai = {
  cfg: loadCfg(),
  sessions: _sessBoot.list,
  activeId: _sessBoot.activeId,
  messages: (_sessBoot.list.find((s) => s.id === _sessBoot.activeId)?.messages) || [],
  pendingCtx: null,
  skillId: "auto",
  sending: false,
  abort: null,
  api: null,      // { go, toast, copyText }
  view: null,     // DOM 引用
  skillCache: null,
  docIndex: null, // path -> { skillId, name, title, brief, chars }
  refDocs: loadRefDocs(), // 已附加的参考文档路径
  refCache: null, // 参考文档全文（data/ctfrefs.js）
  lastUsedSkill: null,
  autoRounds: 0,
  callRounds: 0,
};

async function loadSkills() {
  if (!ai.skillCache) {
    const mod = await import("../data/ctfskills.js");
    ai.skillCache = mod.CTF_SKILLS || {};
  }
  return ai.skillCache;
}

function buildDocIndex(skills = ai.skillCache) {
  const map = new Map();
  for (const sk of Object.values(skills || {})) {
    for (const d of sk.docs || []) map.set(d.path, { ...d, skillId: sk.id, skillLabel: sk.label });
  }
  ai.docIndex = map;
  // 清理已不存在的残留勾选
  const alive = ai.refDocs.filter((p) => map.has(p));
  if (alive.length !== ai.refDocs.length) { ai.refDocs = alive; saveRefDocs(); }
  return map;
}

async function loadRefs() {
  if (!ai.refCache) {
    const mod = await import("../data/ctfrefs.js");
    ai.refCache = mod.CTF_REFS || {};
  }
  return ai.refCache;
}

/* ================= 自定义 Skills 与 MCP 服务器（AI 设置） ================= */

function cloneJson(v, fallback) {
  try { return JSON.parse(JSON.stringify(v)); } catch { return fallback; }
}
function newId(prefix) {
  return prefix + "-" + Date.now().toString(36).slice(-4) + Math.random().toString(36).slice(2, 6);
}
function enabledCustomSkills(cfg = ai.cfg) {
  return (cfg.customSkills || []).filter((s) => s && s.enabled !== false && String(s.body || "").trim());
}
function customSkillMeta(cs) {
  const body = String(cs.body || "").trim();
  return {
    id: cs.id, label: cs.name || cs.id, desc: cs.desc || "",
    text: body, chars: body.length, docs: [], custom: true, auto: !!cs.auto,
  };
}
function findCustomSkill(id, cfg = ai.cfg) {
  return (cfg.customSkills || []).find((s) => s && s.id === id) || null;
}
/** 输入框技能下拉的选项：内置 11 个 + 已启用的自定义技能 */
function skillOptions(cfg = ai.cfg) {
  const out = SKILL_OPTIONS.slice();
  for (const cs of (cfg.customSkills || [])) {
    if (!cs || cs.enabled === false || !cs.id) continue;
    out.push({ id: cs.id, label: "自定义 · " + (cs.name || cs.id) });
  }
  return out;
}
function skillLabelOf(id, cfg = ai.cfg) {
  if (SKILL_LABEL[id]) return SKILL_LABEL[id];
  const cs = findCustomSkill(id, cfg);
  return cs ? "自定义 · " + (cs.name || cs.id) : id;
}
function parseSkillMd(text, filename) {
  const raw = String(text || "").replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n").trim();
  const meta = {};
  let body = raw;
  const fm = raw.match(/^---\s*\n([\s\S]*?)\n---\s*(?:\n|$)/);
  if (fm) {
    body = raw.slice(fm[0].length).trim();
    for (const line of fm[1].split("\n")) {
      const m = line.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
      if (!m) continue;
      let v = m[2].trim().replace(/^["']|["']$/g, "");
      if (v === ">" || v === "|") v = "";
      meta[m[1].toLowerCase()] = v;
    }
  }
  const fallback = String(filename || "").replace(/\.[a-z0-9]+$/i, "").trim();
  return { name: meta.name || fallback || "未命名技能", desc: meta.description || meta.desc || "", body };
}

/* ================= 工具 ================= */

function normalizeBase(s) {
  return String(s || "").trim().replace(/\/+$/, "");
}
function isLocalBase(s) {
  try {
    const u = new URL(normalizeBase(s));
    return ["127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0"].includes(u.hostname);
  } catch { return false; }
}
function cfgReady(cfg = ai.cfg) {
  if (!normalizeBase(cfg.baseUrl)) return false;
  if (!String(cfg.model || "").trim()) return false;
  if (!String(cfg.apiKey || "").trim() && !isLocalBase(cfg.baseUrl)) return false;
  return true;
}
function autoPickSkill(text) {
  const low = String(text || "").toLowerCase();
  if (!low.trim()) return null;
  let best = null, bestScore = 0;
  for (const [id, words] of Object.entries(AUTO_HINTS)) {
    let score = 0;
    for (const w of words) {
      if (!low.includes(w)) continue;
      // 纯 ASCII 关键字的权重按长度给一点区分，避免 "ai" / "id" 这类两字母词误伤
      score += /^[a-z0-9_-]+$/.test(w) ? (w.length <= 2 ? 0.5 : w.length >= 6 ? 2 : 1.2) : 1.5;
    }
    if (score > bestScore) { bestScore = score; best = id; }
  }
  // 至少要有一个像样的命中：总分 ≥ 1.5，或两字母词命中 ≥ 2 次不太可能，直接取阈值
  return best && bestScore >= 1.5 ? best : null;
}

/* ================= 提示词构建 ================= */

async function buildSystemPrompt(skillId, hintText) {
  let sys = SYSTEM_BASE;
  const catalog = toolCatalogText();
  if (catalog) {
    const st = localOpStat();
    sys += `\n\n## 本地可执行文本操作 id 速查（run 的 id 取值，共 ${st.runnable} 个；未列出的用 search 查；另有 ${st.file} 个文件类操作需在操作台拖入文件）\n${catalog}`;
  }
  let used = null;
  const loadedSkills = [];
  let skills = {};
  try { skills = await loadSkills(); } catch { /* 技能模块载入失败则仅用基础提示词 */ }
  if (skills && Object.keys(skills).length && !ai.docIndex) buildDocIndex(skills);
  // 合并已启用的自定义 Skills（不改写内置缓存）
  const allSkills = { ...skills };
  const customSkills = enabledCustomSkills();
  for (const cs of customSkills) allSkills[cs.id] = customSkillMeta(cs);

  const pushSkill = (id, role) => {
    const sk = allSkills[id];
    if (!sk || !sk.text) return;
    loadedSkills.push(id);
    sys += `\n\n## 已加载技能：${sk.label || id}（${id}）\n${role}\n\n${sk.text}`;
  };

  if (skillId === "auto") {
    // 渐进式披露：先给 solve-challenge 调度总纲，再按关键词补对应方向 SKILL.md
    const picked = autoPickSkill(hintText);
    used = picked || "solve-challenge";
    pushSkill("solve-challenge", "以下为 CTF 调度总纲（先侦察、判定主方向，再按对应方向方法推进；技能末尾列出可请求的参考文档）：");
    if (picked) pushSkill(picked, "以下为该方向的 SKILL.md 全文（方法要点与参考文档目录），优先按其条目作答，并结合题目实际证据判断：");
  } else if (skillId && allSkills[skillId]) {
    used = skillId;
    const isCustom = !!findCustomSkill(skillId);
    pushSkill(skillId, isCustom
      ? "以下为用户自定义技能全文，优先按其步骤 / 脚本处理，并结合题目实际证据判断（与内置 flag 纪律冲突时以 flag 纪律为准）："
      : skillId === "solve-challenge"
        ? "以下为 CTF 调度总纲（先侦察、判定主方向，再按对应方向方法推进）："
        : "以下为该方向的 SKILL.md 全文（方法要点与参考文档目录），优先按其条目作答，并结合题目实际证据判断：");
  }

  // 自定义技能：勾选「自动注入」的，在任何方向下都追加到系统提示
  const already = new Set(loadedSkills);
  for (const cs of customSkills) {
    if (!cs.auto || already.has(cs.id)) continue;
    const meta = allSkills[cs.id];
    if (!meta || !meta.text) continue;
    loadedSkills.push(cs.id);
    sys += `\n\n## 已加载自定义技能：${meta.label}（${cs.id}）\n以下是用户自行添加的技能说明，请与前述方向方法结合使用；若与内置纪律冲突，以 flag 纪律与安全边界为准：\n\n${meta.text}`;
  }

  // MCP 服务器与工具清单（由本机服务真实执行）
  const mcpText = mcpPromptText();
  if (mcpText) {
    sys += `\n\n## MCP 工具（由本机服务执行，真实可用）\n用户已在「AI 设置 → MCP」启用以下服务器。需要时在回复最后单独输出一行指令（每行一条、一行一个合法 JSON 对象，仍受每轮最多 ${MAX_CALLS_PER_ROUND} 条限制）：\n[[CALL: {"tool":"mcp","server":"<服务器 id>","name":"<工具名>","args":{…}}]]\nargs 必须是 JSON 对象，键名与必填项（带 * 的为必填）见下方清单；结果由本机服务真实执行后以「【本地工作台调用结果】」回传。不要编造 MCP 输出；失败时按错误信息修正参数，或换别的办法。\n${mcpText}`;
  }

  // 已附加的参考文档全文
  const docs = [];
  const skipped = [];
  if (ai.refDocs.length) {
    try {
      const refs = await loadRefs();
      const budget = REFS_BUDGET + 60000;
      let left = budget;
      for (const p of ai.refDocs) {
        const d = refs[p];
        if (!d || !d.text) continue;
        if (d.text.length > left) { skipped.push(p); continue; }
        left -= d.text.length;
        docs.push(p);
        const title = ai.docIndex?.get(p)?.title || d.title || p;
        sys += `\n\n## 参考文档全文：${p}（${title}）\n${d.text}`;
      }
    } catch { /* 参考文档载入失败则跳过 */ }
  }
  return { sys, used, loadedSkills, docs, skipped };
}

/* 解析模型回复末尾的 [[LOAD: 分类/文件.md]] 指令 */
function extractLoadDirectives(text) {
  const re = /\[\[LOAD:\s*([A-Za-z0-9_-]+\/[A-Za-z0-9._-]+\.md)\s*\]\]/gi;
  const valid = [], unknown = [];
  const cleaned = String(text || "").replace(re, (m, p) => {
    const path = p.replace(/^\/+/, "");
    if (ai.docIndex && ai.docIndex.has(path)) {
      if (!valid.includes(path)) valid.push(path);
    } else if (!unknown.includes(path)) unknown.push(path);
    return "";
  }).replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
  return { cleaned, valid, unknown };
}

/* ---------- 本地工作台工具：模型通过 [[CALL: {...}]] 调用本机操作 ---------- */

function clipStr(s, n) {
  const t = String(s == null ? "" : s).replace(/\s+/g, " ").trim();
  return t.length > n ? t.slice(0, n - 1) + "…" : t;
}

function localOpStat() {
  try {
    const ops = allOps();
    const runnable = ops.filter((o) => o.kind !== "file" && (o.run || o.encode || o.decode));
    return { total: ops.length, runnable: runnable.length, file: ops.filter((o) => o.kind === "file").length };
  } catch { return { total: 0, runnable: 0, file: 0 }; }
}

function toolCatalogText() {
  try {
    const ops = allOps().filter((o) => o.kind !== "file" && (o.run || o.encode || o.decode));
    const byCat = new Map();
    for (const o of ops) {
      if (!byCat.has(o.cat)) byCat.set(o.cat, []);
      byCat.get(o.cat).push(o.id);
    }
    const lines = [];
    for (const c of CATEGORIES) {
      const ids = byCat.get(c.id);
      if (ids && ids.length) lines.push(`- ${c.name}（${c.id}）：${ids.join(" ")}`);
    }
    return lines.join("\n");
  } catch { return ""; }
}

function withTimeout(p, ms, msg) {
  let t = null;
  return Promise.race([
    Promise.resolve(p).finally(() => clearTimeout(t)),
    new Promise((_, rej) => { t = setTimeout(() => rej(new Error(msg)), ms); }),
  ]);
}

function opParamBrief(op) {
  return (op.params || []).map((d) =>
    `${d.key}${d.type === "select" ? "(" + (d.options || []).map((o) => o.value).join("/") + ")" : ":" + d.type}` +
    `${d.default !== undefined && d.default !== "" && typeof d.default !== "object" ? "=" + d.default : ""}`
  ).join("、");
}

async function toolRun(a) {
  const id = String(a.id || "").trim();
  const op = getOp(id);
  if (!op) {
    const sims = searchOps(id || String(a.name || ""), 5).map((o) => `${o.id}（${o.name}）`);
    return { label: `run ${id || "?"}`, arg: "", ok: false, err: `未找到操作 id "${id}"。${sims.length ? "相近操作：" + sims.join("、") + "；" : ""}可用 search 工具搜索，或核对 id 速查表。` };
  }
  if (op.kind === "file" || (!op.run && !op.encode && !op.decode)) {
    return { label: `run ${op.id} · ${op.name}`, arg: "", ok: false, err: `「${op.name}」(${op.id}) 是文件类操作，必须由用户在操作台拖入文件；可让用户打开 #/op/${op.id}（或用 open 工具）后拖入文件，或把文本片段贴进对话。` };
  }
  const avail = [op.decode || op.run ? "decode" : "", op.encode || op.run ? "encode" : "", op.run || op.encode ? "run" : ""].filter(Boolean);
  let dir = String(a.dir || "").trim().toLowerCase();
  if (!dir) dir = op.decode ? "decode" : (op.run ? "run" : "encode");
  if (!["decode", "encode", "run"].includes(dir)) {
    return { label: `run ${op.id}`, arg: "", ok: false, err: `不支持的 dir "${dir}"（可选：decode / encode / run；操作 ${op.id} 支持：${avail.join(" / ") || "无"}）。` };
  }
  if (!avail.includes(dir)) {
    return { label: `run ${op.id} · ${dir}`, arg: "", ok: false, err: `操作 ${op.id}（${op.name}）不支持方向 "${dir}"（可用：${avail.join(" / ") || "无"}）。` };
  }
  const input = a.input == null ? "" : String(a.input);
  if (input.length > CALL_INPUT_LIMIT) {
    return { label: `run ${op.id}`, arg: "", ok: false, err: `input 过大（${input.length} 字符，上限 ${CALL_INPUT_LIMIT}）；大文件请在操作台处理。` };
  }
  const params = {};
  if (a.params && typeof a.params === "object" && !Array.isArray(a.params)) {
    for (const d of op.params || []) {
      if (!Object.prototype.hasOwnProperty.call(a.params, d.key)) continue;
      let v = a.params[d.key];
      if (d.type === "bool") v = v === true || v === "true" || v === 1 || v === "1";
      else if (d.type === "number") { v = Number(v); if (!Number.isFinite(v)) continue; }
      else if (d.type === "select") { if (!(d.options || []).some((o) => String(o.value) === String(v))) continue; v = String(v); }
      else { if (v == null) continue; v = String(v); }
      params[d.key] = v;
    }
  }
  const hasParams = Object.keys(params).length > 0;
  const label = `run ${op.id} · ${dir} · ${op.name}`;
  const arg = `input: ${clipStr(input, 160) || "（空）"}${hasParams ? " | params: " + JSON.stringify(params) : ""}`;
  try {
    const res = await withTimeout(runOp(op, dir, input, params, {}), 20000, `操作 ${op.id} 执行超时（>20s）`);
    let out = String(res.text || "");
    if (res.files && res.files.length) {
      out += `${out ? "\n" : ""}（另生成 ${res.files.length} 个文件：${res.files.map((f) => f.name).join("、")}；文件内容不在对话中回传，完整结果请在操作台执行导出）`;
    }
    return { label, arg, ok: true, ms: Math.round(res.ms || 0), out };
  } catch (e) {
    return { label, arg, ok: false, err: (e && e.message) || String(e) };
  }
}

async function toolAuto(a) {
  const input = a.input == null ? "" : String(a.input);
  if (!input.trim()) return { label: "auto · 一键求解", arg: "", ok: false, err: "缺少 input 文本。" };
  if (input.length > CALL_INPUT_LIMIT) return { label: "auto · 一键求解", arg: "", ok: false, err: `input 过大（${input.length} 字符，上限 ${CALL_INPUT_LIMIT}）。` };
  const depth = Math.max(1, Math.min(4, Math.round(Number(a.depth) || 3)));
  const crib = a.crib == null ? "" : String(a.crib);
  const label = `auto · 一键求解（depth ${depth}${crib ? " · 已知明文" : ""}）`;
  const arg = `input: ${clipStr(input, 160)}${crib ? " | crib: " + clipStr(crib, 40) : ""}`;
  try {
    const r = await withTimeout(autoSolve(input, { depth, crib, limit: 12 }), 25000, "一键求解超时（>25s）");
    const lines = [];
    lines.push(`flags：${(r.flags || []).length ? r.flags.join("、") : "无"}`);
    if (r.peel && r.peel.length) lines.push(`脱壳链：${r.peel.join(" → ")}`);
    const hints = (r.hints || []).map((h) => h.name || h.id || String(h)).slice(0, 5);
    if (hints.length) lines.push(`识别提示：${hints.join("、")}`);
    const results = r.results || [];
    lines.push(`候选结果（共 ${results.length} 个，按评分排序，显示前 ${Math.min(6, results.length)} 个）：`);
    results.slice(0, 6).forEach((x, i) => {
      const path = x.path && x.path.length ? `（${x.path.join(" > ")}）` : "";
      lines.push(`${i + 1}. [分 ${Number(x.score || 0).toFixed(2)}]${path} ${clipStr(x.text, 200)}`);
    });
    if (!results.length) lines.push("（无候选结果）");
    return { label, arg, ok: true, out: lines.join("\n") };
  } catch (e) {
    return { label, arg, ok: false, err: (e && e.message) || String(e) };
  }
}

function toolSearch(a) {
  const q = String(a.q || a.query || "").trim();
  const limit = Math.min(12, Math.max(1, Math.round(Number(a.limit) || 8)));
  const label = `search "${clipStr(q, 30) || "（空）"}"`;
  const arg = `q: ${clipStr(q, 60) || "（空）"} · limit ${limit}`;
  if (!q) {
    const cats = CATEGORIES.filter((c) => c.id !== "home" && !c.page);
    const st = localOpStat();
    return {
      label, arg, ok: true,
      out: `共 ${st.total} 个操作（${st.runnable} 个文本类可代调 / ${st.file} 个文件类需拖入文件）。分类（id：名称，操作数）：\n` +
        cats.map((c) => `${c.id}（${c.name}，${catCount(c.id)}）`).join("、"),
    };
  }
  const lines = [];
  const exact = getOp(q);
  if (exact) {
    const dirs = [exact.decode || exact.run ? "decode" : "", exact.encode || exact.run ? "encode" : "", exact.run || exact.encode ? "run" : ""].filter(Boolean).join(" / ");
    lines.push(`精确匹配：${exact.id}（${exact.name}｜${exact.kind === "file" ? "文件类，需用户在操作台拖入文件，不能代调" : "文本类，可用 run 代调"}｜分类 ${exact.cat}）`);
    lines.push(`说明：${exact.desc || "—"}`);
    lines.push(`方向：${dirs || "—"}${opParamBrief(exact) ? " · 参数：" + opParamBrief(exact) : ""}`);
  }
  const ops = searchOps(q, limit);
  if (ops.length) {
    lines.push(`操作匹配（${ops.length} 个）：`);
    for (const o of ops) lines.push(`- ${o.id}（${o.name}｜${o.kind === "file" ? "文件类，需拖入" : "文本类可代调"}）${clipStr(o.desc || "", 48)}`);
  } else if (!exact) {
    lines.push(`操作库没有匹配 "${q}" 的条目；试试更短的关键词（如 base64、morse、zip、rsa、hash）。`);
  }
  const kws = q.toLowerCase().split(/[\s,，;；/]+/).filter(Boolean);
  if (kws.length) {
    const kb = KB.filter((k) => {
      const hay = [k.title, k.tag, k.scene, ...(k.steps || [])].join(" ").toLowerCase();
      return kws.some((w) => hay.includes(w));
    }).slice(0, 4);
    if (kb.length) {
      lines.push("套路手册匹配：");
      for (const k of kb) lines.push(`- ${k.title}（${k.tag}）→ 推荐操作：${(k.ops || []).join(", ") || "—"}`);
    }
  }
  return { label, arg, ok: true, out: lines.join("\n") };
}

function toolEvidence(a) {
  let list = [];
  try {
    if (ai.api && typeof ai.api.evidenceList === "function") list = ai.api.evidenceList();
    else list = JSON.parse(localStorage.getItem("ebmisc.evidence.v1") || "[]");
  } catch { list = []; }
  if (!Array.isArray(list)) list = [];
  const limit = Math.min(10, Math.max(1, Math.round(Number(a.limit) || 6)));
  const label = "evidence · 读取本机证据链";
  const arg = `limit: ${limit}`;
  if (!list.length) return { label, arg, ok: true, out: "证据链为空（尚未执行操作、一键求解或记录证据）。" };
  const rows = list.slice(0, limit).map((r, i) => {
    let tm = "";
    try { tm = r.t ? new Date(r.t).toLocaleString("zh-CN", { hour12: false, month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }) : ""; } catch { /* ignore */ }
    return `${i + 1}. [${tm}] ${r.opName || r.opId || "操作"}${r.opId && r.opName ? `（${r.opId}）` : ""} · ${r.label || r.verdict || ""}${r.flag ? ` · flag: ${r.flag}` : ""}\n   输入摘要：${r.in || "—"}\n   输出摘要：${r.out || "—"}${r.ms ? ` · ${r.ms} ms` : ""}`;
  });
  const flags = Array.from(new Set(list.map((r) => r.flag).filter(Boolean)));
  return { label, arg, ok: true, out: `${rows.join("\n")}\n（共 ${list.length} 条，显示最近 ${rows.length} 条${flags.length ? "；已判定的 flag：" + flags.join("、") : ""}）` };
}

function toolOpen(a) {
  const route = String(a.route || a.hash || "").trim();
  const label = `open ${route || "?"}`;
  let valid = false, m;
  if (/^#\/(home|ops|kb|onestep|scripts|tools|localtools)$/.test(route)) valid = true;
  else if ((m = route.match(/^#\/op\/([A-Za-z0-9_-]+)$/))) valid = !!getOp(m[1]);
  else if ((m = route.match(/^#\/cat\/([A-Za-z0-9_-]+)$/))) valid = !!CATEGORIES.find((c) => c.id === m[1]);
  if (!valid) return { label, arg: "", ok: false, err: `无效或不允许的路由 "${route}"（可用 #/home、#/ops、#/op/<id>、#/cat/<id>、#/kb、#/onestep、#/scripts、#/tools、#/localtools）` };
  if (!ai.api || typeof ai.api.go !== "function") return { label, arg: "", ok: false, err: "当前环境不支持页面跳转。" };
  ai.api.go(route);
  return { label, arg: `route: ${route}`, ok: true, out: `已打开工作台页面 ${route}` };
}

/* ---------- MCP（Model Context Protocol）：AI 设置里添加的服务器，经本机服务执行 ---------- */

function mcpSchemaBrief(schema) {
  if (!schema || typeof schema !== "object") return "";
  const props = schema.properties && typeof schema.properties === "object" ? schema.properties : {};
  const req = new Set(Array.isArray(schema.required) ? schema.required : []);
  return Object.entries(props).slice(0, 12).map(([k, v]) => {
    let t = (v && v.type) || "any";
    if (v && Array.isArray(v.enum) && v.enum.length) t = "enum:" + v.enum.slice(0, 8).join("/");
    return `${k}${req.has(k) ? "*" : ""}:${t}`;
  }).join("、");
}
function mcpPromptText() {
  const servers = (ai.cfg.mcpServers || []).filter((s) => s && s.enabled !== false);
  if (!servers.length) return "";
  const lines = [];
  for (const s of servers) {
    const tools = Array.isArray(s.tools) ? s.tools : [];
    lines.push(`### ${s.name || s.id}（server id: ${s.id}，${s.transport === "stdio" ? "stdio 本机进程" : "HTTP"}）`);
    if (!tools.length) {
      lines.push("- 尚未获取工具列表：请提示用户在「AI 设置 → MCP」对这台服务器点「检测 / 获取工具」，否则无法调用。");
      continue;
    }
    for (const t of tools.slice(0, 40)) {
      const brief = mcpSchemaBrief(t.inputSchema);
      lines.push(`- ${t.name}（${brief || "无参数"}）— ${clipStr(t.description || "（无说明）", 150)}`);
    }
    if (tools.length > 40) lines.push(`- …另有 ${tools.length - 40} 个工具未列出`);
  }
  return lines.join("\n");
}
function mcpWire(srv) {
  return {
    transport: srv.transport === "stdio" ? "stdio" : "http",
    url: srv.url || "",
    headers: srv.headers && typeof srv.headers === "object" ? srv.headers : {},
    command: srv.command || "",
    args: Array.isArray(srv.args) ? srv.args : [],
    env: srv.env && typeof srv.env === "object" ? srv.env : {},
  };
}
async function mcpApi(path, body, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs || 90000);
  try {
    let res;
    try {
      res = await fetch("/api/mcp/" + path, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: ctrl.signal,
      });
    } catch (e) {
      if (e && e.name === "AbortError") throw new Error("MCP 请求超时");
      throw new Error("无法连接本机服务（请用 Start-Windows.bat、Start.py 或 node serve.mjs 启动；静态托管不支持 MCP）");
    }
    let data = null;
    try { data = await res.json(); } catch { /* 非 JSON */ }
    if (res.status === 501) throw new Error((data && data.error) || "当前本机服务不支持 MCP，请使用 Start.py 或更新后的 serve.mjs");
    if (!data) throw new Error(`本机服务返回异常（HTTP ${res.status}）`);
    if (!data.ok) throw new Error(data.error || "MCP 请求失败");
    return data;
  } finally { clearTimeout(timer); }
}
function mcpResultText(result) {
  if (result == null) return "（无返回内容）";
  if (typeof result === "string") return result;
  if (typeof result === "object" && Array.isArray(result.content)) {
    const parts = result.content.map((it) => {
      if (!it || typeof it !== "object") return String(it);
      if (it.type === "text") return String(it.text || "");
      if (it.type === "image") return `[图片 ${it.mimeType || "image"}，约 ${it.data ? Math.round(String(it.data).length * 0.75) : 0} 字节；未在对话中显示]`;
      if (it.type === "audio") return `[音频 ${it.mimeType || "audio"}；未在对话中显示]`;
      if (it.type === "resource") {
        const r = it.resource || {};
        return `[资源 ${r.uri || ""}] ${r.text || (r.blob ? `（二进制，约 ${Math.round(String(r.blob).length * 0.75)} 字节）` : "")}`;
      }
      if (it.type === "resource_link") return `[资源链接] ${it.uri || ""} ${it.name || ""}`;
      return JSON.stringify(it).slice(0, 400);
    }).filter((x) => x !== "");
    const body = parts.join("\n") || "（MCP 工具返回了空 content）";
    return (result.isError ? "MCP 工具报告错误：\n" : "") + body +
      (result.structuredContent ? `\n结构化结果：${JSON.stringify(result.structuredContent).slice(0, 2000)}` : "");
  }
  try { return JSON.stringify(result, null, 2).slice(0, 4000); } catch { return String(result); }
}
async function toolMcp(a) {
  const sid = String(a.server || a.serverId || "").trim();
  const name = String(a.name || a.toolName || "").trim();
  const srv = (ai.cfg.mcpServers || []).find((s) => s && s.id === sid && s.enabled !== false);
  const label = `mcp ${srv ? (srv.name || sid) : (sid || "?")} / ${name || "?"}`;
  const arg = `server: ${sid || "（空）"} · name: ${name || "（空）"} · args: ${clipStr(JSON.stringify(a.args || {}), 120)}`;
  if (!sid) return { label, arg, ok: false, err: "缺少 server（MCP 服务器 id）；请查看系统提示「MCP 工具」段里的 server id。" };
  if (!srv) {
    const on = (ai.cfg.mcpServers || []).filter((s) => s && s.enabled !== false).map((s) => `${s.id}（${s.name || ""}）`);
    return { label, arg, ok: false, err: `未找到已启用的 MCP 服务器 "${sid}"；可用：${on.join("、") || "无（请让用户在「AI 设置 → MCP」添加并启用）"}。` };
  }
  if (!name) return { label, arg, ok: false, err: "缺少 name（MCP 工具名）。" };
  let args = {};
  if (a.args && typeof a.args === "object" && !Array.isArray(a.args)) args = a.args;
  else if (typeof a.args === "string" && a.args.trim()) {
    try {
      const parsed = JSON.parse(a.args);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) args = parsed;
    } catch { /* 字符串不是合法 JSON 对象则按空参数调用 */ }
  }
  try {
    const t0 = performance.now();
    const r = await mcpApi("call", { server: mcpWire(srv), name, args }, 90000);
    return { label, arg, ok: true, ms: Math.round(performance.now() - t0), out: mcpResultText(r.result) };
  } catch (e) {
    return { label, arg, ok: false, err: (e && e.message) || String(e) };
  }
}

async function executeToolCall(call) {
  const tool = String((call && call.tool) || "").trim().toLowerCase();
  const t0 = performance.now();
  let rec = null;
  try {
    if (tool === "run") rec = await toolRun(call);
    else if (tool === "auto") rec = await toolAuto(call);
    else if (tool === "search") rec = toolSearch(call);
    else if (tool === "evidence") rec = toolEvidence(call);
    else if (tool === "open") rec = toolOpen(call);
    else if (tool === "mcp") rec = await toolMcp(call);
    else rec = { label: `未知工具 ${tool || "?"}`, arg: "", ok: false, err: `未知工具 "${tool}"；可用：run / auto / search / evidence / open / mcp。` };
  } catch (e) {
    rec = { label: (rec && rec.label) || tool || "call", arg: "", ok: false, err: (e && e.message) || String(e) };
  }
  const raw = String(rec.out == null ? "" : rec.out);
  const cut = raw.length > CALL_OUT_LIMIT;
  return {
    tool: tool || "?",
    label: String(rec.label || tool || "call").slice(0, 140),
    arg: clipStr(rec.arg || "", 200),
    ok: !!rec.ok,
    ms: rec.ms != null ? Math.max(0, Math.round(Number(rec.ms) || 0)) : Math.max(0, Math.round(performance.now() - t0)),
    out: cut ? raw.slice(0, CALL_OUT_LIMIT) + `\n…（输出过长已截断，原长 ${raw.length} 字符）` : raw,
    cut,
    err: rec.err ? String(rec.err).slice(0, 600) : "",
  };
}

function callRecordText(c, i) {
  const head = `${i + 1}. ${c.label || c.tool} — ${c.ok ? "成功" : "失败"}${c.ms ? `（${c.ms} ms）` : ""}`;
  let body = "";
  if (c.err) body += `\n错误：${c.err}`;
  if (c.out) body += `\n输出：\n${c.out}`;
  if (!c.err && !c.out) body += "\n（无输出）";
  return head + body;
}

function formatCallsForModel(calls) {
  const list = Array.isArray(calls) ? calls : [];
  const failed = list.some((c) => !c.ok);
  return `【本地工作台调用结果】（系统已在本地真实执行：浏览器内操作 / 本机 MCP 服务；调用指令已从用户可见回复中移除）
${list.map(callRecordText).join("\n\n")}
${failed ? "有调用失败：请按错误信息修正参数、用 search 找正确的操作 id，或改用别的思路；不要编造工具输出。" : "请基于以上真实结果继续：需要时再调用（每轮最多 3 条，最多自动续答 4 轮），否则直接给出分析或最终结论。"}`;
}

function extractCallDirectives(text) {
  const calls = [], errors = [], keep = [];
  for (const line of String(text || "").split(/\r?\n/)) {
    if (!/^\s*\[\[CALL:/i.test(line)) { keep.push(line); continue; }
    const m = line.match(/^\s*\[\[CALL:\s*(.*?)\s*\]\]\s*$/i);
    if (!m) { errors.push("指令行缺少结尾 ]]"); continue; }
    let j;
    try { j = JSON.parse(m[1]); } catch { errors.push("JSON 无法解析"); continue; }
    if (!j || typeof j !== "object" || Array.isArray(j)) { errors.push("参数必须是 JSON 对象"); continue; }
    calls.push(j);
  }
  const cleaned = keep.join("\n").replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
  return { cleaned, calls, errors };
}

function stripCallForDisplay(text) {
  return String(text || "").split(/\r?\n/).filter((line) => !/^\s*\[\[CALL:/i.test(line)).join("\n").trim();
}

function buildHistory(userText, ctxText) {
  const hist = ai.messages.filter((m) => !m.streaming && m.role && (m.content || m.ctx || (Array.isArray(m.calls) && m.calls.length)));
  const out = [];
  for (let i = 0; i < hist.length; i++) {
    const m = hist[i];
    if (i === hist.length - 1 && m.role === "user" && !m.ctx && m.content === userText) {
      out.push({ role: "user", content: ctxText ? `【操作台上下文】\n${ctxText}\n\n【我的问题】\n${userText}` : userText });
    } else {
      if (m.role === "user") {
        const c = m.ctx ? `【操作台上下文】\n${m.ctx.title ? m.ctx.title + "\n" : ""}${m.ctx.text || ""}\n\n【我的问题】\n${m.content || "请分析以上操作台结果。"}` : m.content;
        out.push({ role: "user", content: c });
      } else {
        const hasCalls = Array.isArray(m.calls) && m.calls.length > 0;
        if (m.content) out.push({ role: "assistant", content: m.content });
        else if (hasCalls) out.push({ role: "assistant", content: "（调用本地工作台工具）" });
        if (hasCalls) out.push({ role: "user", content: formatCallsForModel(m.calls) });
      }
    }
  }
  // 上下文预算：从最近的消息往前保留，总量超过 110k 字符即截断更早的部分
  let total = 0;
  const keep = [];
  for (let i = out.length - 1; i >= 0; i--) {
    total += out[i].content.length;
    if (total > 110000 && keep.length >= 2) break;
    keep.unshift(out[i]);
  }
  return keep;
}

/* ================= 网络请求 ================= */

async function readErr(r) {
  let t = "";
  try { t = await r.text(); } catch { /* ignore */ }
  try {
    const j = JSON.parse(t);
    const m = j?.error?.message || j?.message || j?.error || j?.msg;
    if (m) return typeof m === "string" ? m : JSON.stringify(m);
  } catch { /* ignore */ }
  return t.slice(0, 300) || ("HTTP " + r.status);
}

async function postChat(cfg, payload, signal) {
  const base = normalizeBase(cfg.baseUrl);
  const url = /\/chat\/completions$/.test(base) ? base : base + "/chat/completions";
  if (cfg.useProxy) {
    let r = null;
    try {
      r = await fetch("/api/ai/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ baseUrl: url, apiKey: cfg.apiKey || "", payload }),
        signal,
      });
    } catch (e) {
      if (e.name === "AbortError") throw e;
      r = null; // 网络层失败 → 尝试直连
    }
    if (r) {
      const ct = (r.headers.get("content-type") || "").toLowerCase();
      const isHtml = ct.includes("text/html");
      const noProxy = r.status === 404 || r.status === 405 || r.status === 501 || isHtml;
      if (!noProxy) return r;
    }
  }
  try {
    return await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(cfg.apiKey ? { "Authorization": "Bearer " + cfg.apiKey } : {}),
        ...(payload.stream ? { "Accept": "text/event-stream" } : {}),
      },
      body: JSON.stringify(payload),
      signal,
    });
  } catch (e) {
    if (e.name === "AbortError") throw e;
    throw new Error("无法连接模型接口：" + e.message +
      "。请确认用 Start-Windows.bat 或 node serve.mjs 启动（启用 /api/ai/chat 本机代理可规避 CORS），或检查接口地址是否允许浏览器直连。");
  }
}

async function consumeStream(res, onDelta, onReasoning) {
  const ct = (res.headers.get("content-type") || "").toLowerCase();
  if (!res.body || ct.includes("application/json")) {
    const j = await res.json();
    if (j.error) throw new Error(typeof j.error === "string" ? j.error : (j.error.message || JSON.stringify(j.error)));
    const m = j.choices?.[0]?.message || {};
    if (m.reasoning_content) onReasoning(String(m.reasoning_content));
    if (m.content) onDelta(String(m.content));
    return;
  }
  const reader = res.body.getReader();
  const dec = new TextDecoder("utf-8");
  let buf = "";
  const handleEvent = (raw) => {
    const lines = raw.split(/\r?\n/);
    const data = lines.filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trimStart()).join("\n").trim();
    if (!data || data === "[DONE]") return;
    let j;
    try { j = JSON.parse(data); } catch { return; }
    if (j.error) throw new Error(typeof j.error === "string" ? j.error : (j.error.message || JSON.stringify(j.error)));
    const ch = j.choices?.[0] || {};
    const d = ch.delta || ch.message || {};
    if (d.reasoning_content) onReasoning(String(d.reasoning_content));
    if (typeof d.content === "string" && d.content) onDelta(d.content);
  };
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let m;
      while ((m = buf.match(/\r?\n\r?\n/))) {
        const ev = buf.slice(0, m.index);
        buf = buf.slice(m.index + m[0].length);
        handleEvent(ev);
      }
    }
    buf += dec.decode();
    if (buf.trim()) {
      if (/^data:/m.test(buf)) handleEvent(buf);
      else {
        try {
          const j = JSON.parse(buf);
          const msg = j.choices?.[0]?.message || {};
          if (msg.reasoning_content) onReasoning(String(msg.reasoning_content));
          if (msg.content) onDelta(String(msg.content));
        } catch { /* 残留碎片忽略 */ }
      }
    }
  } finally {
    try { await reader.cancel(); } catch { /* ignore */ }
  }
}

async function testConnection(cfg) {
  const t0 = performance.now();
  const payload = { model: cfg.model, messages: [{ role: "user", content: "ping，只需回复 pong" }], stream: false, max_tokens: 8, temperature: 0 };
  const res = await postChat(cfg, payload);
  if (!res.ok) throw new Error(await readErr(res));
  const txt = await res.text();
  let j = null;
  try { j = JSON.parse(txt); } catch { /* 非 JSON */ }
  if (!j) throw new Error("接口返回的不是 JSON：" + txt.slice(0, 160));
  if (j.error) throw new Error(typeof j.error === "string" ? j.error : (j.error.message || JSON.stringify(j.error)));
  const text = j.choices?.[0]?.message?.content ?? j.choices?.[0]?.text ?? "";
  return { ms: Math.round(performance.now() - t0), reply: String(text).trim().slice(0, 40) };
}

/* ================= Markdown 渲染（无第三方库，先转义再排版） ================= */

function codeBlockHtml(lang, code) {
  const l = esc(String(lang || "text").trim() || "text");
  return `<div class="ai-code"><div class="ai-code-head"><span>${l}</span><button type="button" class="ai-copy" data-ai-copy>复制</button></div><pre><code>${esc(String(code).replace(/\n$/, ""))}</code></pre></div>`;
}

export function mdToHtml(src) {
  if (!src) return "";
  const codes = [];
  let s = String(src).replace(/\r\n/g, "\n");
  const hold = (lang, code) => { const i = codes.push({ lang, code }) - 1; return `\u0000CODE${i}\u0000`; };
  s = s.replace(/```([^\n`]*)\n([\s\S]*?)```/g, (_, lang, code) => hold(lang, code));
  // 流式输出中尚未闭合的代码块：按代码块渲染到末尾
  s = s.replace(/```([^\n`]*)\n([\s\S]*)$/, (_, lang, code) => hold(lang, code));
  s = esc(s);
  s = s.replace(/`([^`\n]+)`/g, "<code>$1</code>");
  s = s.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/\b((?:flag|ctf|FLAG|CTF)[A-Za-z0-9_]*)\{([^{}\n<]{1,200})\}/g, '<span class="ai-flag">$1{$2}</span>');

  let html = "", listType = "", para = [];
  const flushPara = () => {
    if (!para.length) return;
    html += `<p>${para.join("<br>")}</p>`;
    para = [];
  };
  const closeList = () => { if (listType) { html += `</${listType}>`; listType = ""; } };

  for (const rawLine of s.split("\n")) {
    const line = rawLine.replace(/\s+$/, "");
    const t = line.trim();
    const cm = t.match(/^\u0000CODE(\d+)\u0000$/);
    if (cm) {
      flushPara(); closeList();
      const c = codes[+cm[1]];
      html += codeBlockHtml(c.lang, c.code);
      continue;
    }
    if (!t) { flushPara(); closeList(); continue; }
    const h = t.match(/^(#{1,4})\s+(.*)$/);
    if (h) { flushPara(); closeList(); const lv = Math.min(4, h[1].length + 1); html += `<h${lv}>${h[2]}</h${lv}>`; continue; }
    if (/^(-{3,}|\*{3,}|_{3,})$/.test(t)) { flushPara(); closeList(); html += "<hr>"; continue; }
    const ul = t.match(/^[-*+•]\s+(.*)$/);
    if (ul) {
      flushPara();
      if (listType !== "ul") { closeList(); html += "<ul>"; listType = "ul"; }
      html += `<li>${ul[1]}</li>`;
      continue;
    }
    const ol = t.match(/^\d+[.)、]\s*(.*)$/);
    if (ol) {
      flushPara();
      if (listType !== "ol") { closeList(); html += "<ol>"; listType = "ol"; }
      html += `<li>${ol[1]}</li>`;
      continue;
    }
    const bq = t.match(/^&gt;\s?(.*)$/);
    if (bq) { flushPara(); closeList(); html += `<blockquote>${bq[1]}</blockquote>`; continue; }
    closeList();
    para.push(t);
  }
  flushPara(); closeList();
  return html;
}

/* ================= 消息渲染 ================= */

function ctxChipHtml(ctx, removable = false) {
  if (!ctx) return "";
  const n = (ctx.text || "").length;
  return `<div class="ai-ctx-chip">${icon("file", 13)}<span class="nm">${esc(ctx.title || "操作台上下文")}</span><span class="muted">约 ${n} 字</span>${removable ? `<button type="button" class="ai-x" data-ai-rmctx title="移除上下文">${icon("close", 13)}</button>` : ""}</div>`;
}

function callsHtml(calls) {
  if (!Array.isArray(calls) || !calls.length) return "";
  const okN = calls.filter((c) => c.ok).length;
  const total = calls.reduce((a, c) => a + (Number(c.ms) || 0), 0);
  const items = calls.map((c) => {
    const parts = [];
    if (c.arg) parts.push(`<div class="ai-call-in">${esc(c.arg)}</div>`);
    if (c.err) parts.push(`<pre class="ai-call-err">${esc(c.err)}</pre>`);
    if (c.out) parts.push(`<pre>${esc(String(c.out).slice(0, 6000))}</pre>`);
    if (!parts.length) parts.push(`<div class="ai-call-in">（无输出）</div>`);
    const meta = `${c.ok ? "本地执行" : "失败"}${c.ms != null ? " · " + Math.round(Number(c.ms) || 0) + " ms" : ""}${c.out ? " · " + String(c.out).length + " 字符" : ""}`;
    return `<details class="ai-call ${c.ok ? "ok" : "err"}">
      <summary>${icon(c.ok ? "check" : "close", 12)}<span class="ai-call-lb">${esc(c.label || c.tool || "调用")}</span><span class="ai-call-meta">${meta}</span></summary>
      <div class="ai-call-body">${parts.join("")}</div>
    </details>`;
  }).join("");
  return `<div class="ai-calls">
    <div class="ai-calls-h">${icon("bolt", 12)} 本地工作台调用 · ${calls.length} 项${calls.length > 1 ? ` · ${okN} 成功` : ""}${total ? ` · ${total} ms` : ""} · 点开核对真实结果</div>
    ${items}
  </div>`;
}

function msgHtml(m, idx) {
  if (m.role === "user") {
    return `<div class="ai-msg ai-msg-user" data-i="${idx}">
      ${m.ctx ? ctxChipHtml(m.ctx) : ""}
      <div class="ai-bubble">${esc(m.content || "").replace(/\n/g, "<br>")}</div>
      <div class="ai-msg-meta">你${m.at ? " · " + new Date(m.at).toLocaleTimeString("zh-CN", { hour12: false }) : ""}</div>
    </div>`;
  }
  const think = m.reasoning ? `<details class="ai-think"><summary>思考过程 · ${m.reasoning.length} 字</summary><pre>${esc(m.reasoning)}</pre></details>` : "";
  const badge = m.skill && m.skill !== "auto" ? `<span class="chip chip-primary ai-skill-badge">${esc(SKILL_LABEL[m.skill] || m.skill)}</span>` : "";
  const docBadge = m.docs && m.docs.length ? `<span class="chip ai-skill-badge" title="${esc(m.docs.join("\n"))}">${icon("book", 11)} 参考 ${m.docs.length} 份</span>` : "";
  const callBadge = Array.isArray(m.calls) && m.calls.length ? `<span class="chip ai-skill-badge">${icon("bolt", 11)} 本地调用 ${m.calls.length}</span>` : "";
  const shown = m.streaming ? stripCallForDisplay(m.content) : m.content;
  const body = shown ? mdToHtml(shown) : (m.streaming ? `<span class="ai-typing"><i></i><i></i><i></i></span>` : `<span class="muted">（无内容）</span>`);
  return `<div class="ai-msg ai-msg-assistant${m.streaming ? " streaming" : ""}" data-i="${idx}">
    <div class="ai-msg-meta">${icon("sparkles", 13)} AI 解题助手 ${badge}${docBadge}${callBadge}${m.streaming ? `<span class="muted">生成中…</span>` : ""}</div>
    ${think}
    <div class="ai-bubble md">${body}</div>
    ${callsHtml(m.calls)}
    ${m.streaming ? "" : `<div class="ai-msg-foot">
      <button type="button" class="ai-link" data-ai-copy-msg>复制 Markdown</button>
      <button type="button" class="ai-link" data-ai-regen>重新生成</button>
      <span class="muted">${m.content ? m.content.length + " 字" : ""}</span>
    </div>`}
  </div>`;
}

function welcomeHtml() {
  const samples = [
    { t: "题目描述 + 附件信息", q: "题目名称：\n题面：\n附件（文件名 / 大小 / 头部 hex / strings 片段）：\n远程服务：\n\n请判断方向并给出解题路线。" },
    { t: "我卡在这一步", q: "题目：\n我已经做到这一步：\n当前输出 / 报错：\n我的判断：\n\n请指出哪里有问题，下一步怎么做。" },
    { t: "整理成五段式 WP", q: "请把下面的解题过程整理成五段式 WP（📌题目分析 / 💡解题思路 / 📝完整解答过程 / ✅最终答案 / ⚠️复盘小结&易错点），用 Markdown 源码块给出：\n\n" },
  ];
  return `<div class="ai-welcome">
    <div class="ai-welcome-ico">${icon("sparkles", 30)}</div>
    <div class="ai-welcome-t">CTF 解题助手已就绪</div>
    <div class="ai-welcome-d">内置开源技能库 <b>ctf-skills</b>（11 个技能 · 105 份参考文档，全文离线）：先按 <code>solve-challenge</code> 调度总纲侦察分诊，再按关键词载入对应方向的 <code>SKILL.md</code>；需要细节时用 <code>[[LOAD: 分类/文件.md]]</code> 或右侧勾选参考文档按需加载全文。flag 必须可复现可溯源。<br>助手还能直接调用<i>本地工作台工具</i>（解码 / 一键求解 / 搜操作 / 读证据链），由浏览器本机执行并把真实结果回传续答，调用卡片显示在回复下方；在任意操作页点输出区右上角的「AI 解读」，可把操作名、输入与输出一并带进来。</div>
    <div class="ai-samples">
      ${samples.map((s) => `<button type="button" class="btn btn-outlined btn-sm" data-ai-fill="${esc(s.q)}">${icon("arrow", 13)} ${esc(s.t)}</button>`).join("")}
    </div>
  </div>`;
}

/* ================= 页面渲染 ================= */

export function askAI(context, api) {
  if (api) ai.api = api;
  ai.pendingCtx = context || null;
  if (ai.api?.go) ai.api.go("#/ai");
  else location.hash = "#/ai";
}

export function renderAI(api) {
  if (api) ai.api = api;
  const ws = document.querySelector("#workspace");
  if (!ws) return;
  const toolStat = localOpStat();

  ws.innerHTML = `
    <div class="ai-page">
      <div class="op-head">
        <div class="op-path"><a href="#/home">首页</a> ${icon("chevron", 12)} AI 解题助手</div>
        <h1 class="op-title">${icon("sparkles", 26)} AI 解题助手</h1>
        <p class="op-desc">按 CTF 解题智能体的角色与纪律工作：先侦察再分诊，flag 必须可复现可溯源。内置 <b>ctf-skills</b> 技能库（11 个技能 SKILL.md + 105 份参考文档，全部离线）：自动分诊先注入 <code>solve-challenge</code> 调度总纲，再按关键词载入方向技能；参考文档可在右侧勾选或由模型用 <code>[[LOAD: 分类/文件.md]]</code> 按需请求。模型接口 OpenAI 兼容，支持流式输出与思考过程；API Key 只保存在本机浏览器。右上角「<b>AI 设置</b>」除模型外还可添加<b>自定义 Skills</b>（SKILL.md / Markdown 指令）与 <b>MCP 服务器</b>（Streamable HTTP / stdio），把外部工具接入对话。助手可通过 <code>[[CALL: {...}]]</code> <b>调用本地工作台</b>（${toolStat.runnable} 个文本操作 / 一键求解 / 搜操作库与套路手册 / 读证据链 / 打开页面 / 调用 MCP 工具），由本机执行并回传真实结果续答。</p>
        <div class="op-tags">
          <span class="chip chip-primary">${icon("sparkles", 13)} CTF 解题智能体</span>
          <span class="chip chip-accent">${icon("bolt", 12)} 本地工作台调用</span>
          <span class="chip">11 技能 · 105 参考文档</span>
          <span class="chip">自定义 Skills</span>
          <span class="chip">MCP 工具</span>
          <span class="chip">SKILL.md 按需载入</span>
          <span class="chip">流式输出</span>
          <span class="chip">flag 纪律 · 反自欺</span>
          <span class="chip">本机存储 Key</span>
        </div>
      </div>

      <div class="ai-shell">
        <section class="card ai-main">
          <div class="ai-topbar">
            <div class="ai-status" id="aiStatus"></div>
            <div class="ai-topbar-btns">
              <button type="button" class="btn btn-text btn-sm" id="aiSkillLibBtn">${icon("book", 15)} 技能库</button>
              <button type="button" class="btn btn-text btn-sm" id="aiCfgBtn">${icon("tune", 15)} AI 设置</button>
              <button type="button" class="btn btn-text btn-sm" id="aiClearBtn">${icon("trash", 15)} 清空对话</button>
            </div>
          </div>
          <div class="ai-banner" id="aiBanner" hidden></div>
          <div class="ai-msgs" id="aiMsgs"></div>
          <div class="ai-compose">
            <div id="aiCtxHost"></div>
            <textarea id="aiInput" spellcheck="false" placeholder="粘贴题面、附件信息或工具输出…（Ctrl + Enter 发送）"></textarea>
            <div class="ai-compose-bar">
              <select id="aiSkillSel" title="技能方向">
                ${skillOptions().map((s) => `<option value="${esc(s.id)}">${esc(s.label)}</option>`).join("")}
              </select>
              <span class="ai-skill-note" id="aiSkillNote"></span>
              <span class="ai-spacer"></span>
              <button type="button" class="btn btn-outlined btn-sm" id="aiRespBtn" hidden>${icon("refresh", 14)} 重新生成</button>
              <button type="button" class="btn btn-outlined btn-sm" id="aiStopBtn" hidden>${icon("close", 14)} 停止</button>
              <button type="button" class="btn btn-filled btn-sm" id="aiSendBtn">${icon("play", 14)} 发送</button>
            </div>
          </div>
        </section>

        <aside class="ai-side">
          <div class="card ai-side-card ai-sess-card">
            <div class="ai-side-t">${icon("history", 15)} 历史会话 <span class="ai-doc-count" id="aiSessCount"></span><button type="button" class="ai-new-btn" id="aiNewBtn" title="新建空白对话">＋ 新对话</button></div>
            <div id="aiSessList" class="ai-sess-list"></div>
            <p class="muted ai-sess-foot">发送后自动按首条提问命名并保存到本机（最多 ${MAX_SESSIONS} 个会话 × 最近 ${MAX_MSGS_PER_SESSION} 条）；点击可随时切回旧会话继续追问。</p>
          </div>
          <div class="card ai-side-card">
            <div class="ai-side-t">${icon("tune", 15)} 当前模型</div>
            <div id="aiSideCfg"></div>
          </div>
          <div class="card ai-side-card">
            <div class="ai-side-t">${icon("bolt", 15)} 本地工作台工具 <span class="ai-doc-count">${toolStat.runnable} 文本 · ${toolStat.file} 文件</span></div>
            <p class="ai-tool-intro">助手可在回复中发出 <code>[[CALL: {...}]]</code>，由浏览器在本机直接执行并把真实结果回传续答（零外发），调用卡片显示在回复下方：</p>
            <div class="ai-tool-list">
              <div><code>run</code><span>执行文本类操作：${toolStat.runnable} 个（Base64 / 摩斯 / 哈希 / 古典 / 分析…）</span></div>
              <div><code>auto</code><span>一键求解：脱壳 + 古典 + 编码链 + flag 收集</span></div>
              <div><code>search</code><span>搜索操作库与套路手册（含文件类操作 id）</span></div>
              <div><code>evidence</code><span>读取本机证据链最近记录</span></div>
              <div><code>open</code><span>打开工作台页面（操作台 / 手册 / 指挥板）</span></div>
              <div><code>mcp</code><span>调用「AI 设置 → MCP」里已连接的服务器工具</span></div>
            </div>
            <p class="muted">每轮最多 3 条、最多自动续答 4 轮；${toolStat.file} 个文件类操作仍需在操作台拖入文件，不能代调。MCP 工具需要本机服务（Start.py / serve.mjs）在线。</p>
          </div>
          <div class="card ai-side-card">
            <div class="ai-side-t">${icon("key", 15)} 技能注入</div>
            <p id="aiSideSkill"></p>
            <p class="muted">SKILL.md 全文只在请求时注入系统提示；自定义 Skills 与「自动注入」开关在「AI 设置 → 技能」里配置。常规操作台页面与常规对话不加载技能库。</p>
          </div>
          <div class="card ai-side-card">
            <div class="ai-side-t">${icon("book", 15)} 参考文档 <span class="ai-doc-count" id="aiDocCount"></span><button type="button" class="ai-link" id="aiSkillLibBtn2" style="margin-left:auto">技能库</button></div>
            <div id="aiDocList" class="ai-doc-list"></div>
            <p class="muted">勾选后随下次请求注入参考文档全文；也可在回复末尾用 <code>[[LOAD: 分类/文件.md]]</code> 让助手按需请求并自动续答。</p>
          </div>
          <div class="card ai-side-card">
            <div class="ai-side-t">${icon("bolt", 15)} 配合操作台</div>
            <p>任意操作页输出区右上角点「AI 解读」，会把操作名、文件名、输入、输出（截断到约 1.6 万字）带到这里的输入框上方，发送时作为「操作台上下文」一并交给模型。</p>
            <p class="muted">没有 Key？在<a href="#/about">关于</a>里的提示不成立时，请点「AI 设置」填写 OpenAI 兼容接口；或在服务端已配置好本地模型（Ollama 等）后直接写本机地址。</p>
          </div>
        </aside>
      </div>
    </div>`;

  const v = {
    msgsEl: ws.querySelector("#aiMsgs"),
    input: ws.querySelector("#aiInput"),
    sendBtn: ws.querySelector("#aiSendBtn"),
    stopBtn: ws.querySelector("#aiStopBtn"),
    respBtn: ws.querySelector("#aiRespBtn"),
    skillSel: ws.querySelector("#aiSkillSel"),
    skillNote: ws.querySelector("#aiSkillNote"),
    ctxHost: ws.querySelector("#aiCtxHost"),
    status: ws.querySelector("#aiStatus"),
    banner: ws.querySelector("#aiBanner"),
    sideCfg: ws.querySelector("#aiSideCfg"),
    sideSkill: ws.querySelector("#aiSideSkill"),
    docList: ws.querySelector("#aiDocList"),
    docCount: ws.querySelector("#aiDocCount"),
    sessList: ws.querySelector("#aiSessList"),
    sessCount: ws.querySelector("#aiSessCount"),
  };
  ai.view = v;
  v.skillSel.value = ai.skillId;

  v.sendBtn.addEventListener("click", () => sendMessage());
  v.stopBtn.addEventListener("click", () => { if (ai.abort) ai.abort.abort(); });
  v.respBtn.addEventListener("click", () => regenerate());
  ws.querySelector("#aiCfgBtn").addEventListener("click", () => openConfig());
  ws.querySelector("#aiSkillLibBtn").addEventListener("click", () => openSkillLib());
  ws.querySelector("#aiSkillLibBtn2").addEventListener("click", () => openSkillLib());
  v.docList.addEventListener("change", (e) => {
    const cb = e.target.closest("[data-ai-doc]");
    if (cb) setRefDoc(cb.dataset.aiDoc, cb.checked);
  });
  v.docList.addEventListener("click", (e) => {
    const rm = e.target.closest("[data-ai-doc-rm]");
    if (rm) setRefDoc(rm.dataset.aiDocRm, false);
  });
  ws.querySelector("#aiClearBtn").addEventListener("click", () => {
    if (ai.sending) { ai.api?.toast?.("正在生成，先停止再清空"); return; }
    const had = ai.messages.length > 0;
    if (ai.activeId) {
      const i = ai.sessions.findIndex((s) => s.id === ai.activeId);
      if (i >= 0) ai.sessions.splice(i, 1);
    }
    ai.activeId = null;
    ai.messages = [];
    ai.pendingCtx = null;
    saveSessions();
    paintPendingCtx(); paintMessages(); renderSessions(); setSending(false);
    ai.api?.toast?.(had ? "对话已清空" : "当前没有对话内容");
  });
  ws.querySelector("#aiNewBtn").addEventListener("click", () => newSession());
  v.sessList.addEventListener("click", (e) => {
    const del = e.target.closest("[data-ai-sess-del]");
    if (del) { e.stopPropagation(); deleteSession(del.dataset.aiSessDel); return; }
    const op = e.target.closest("[data-ai-sess-open]");
    if (op) switchSession(op.dataset.aiSessOpen);
  });
  v.skillSel.addEventListener("change", () => {
    ai.skillId = v.skillSel.value;
    updateSide();
  });
  v.input.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); sendMessage(); }
  });

  v.msgsEl.addEventListener("click", async (e) => {
    const copyCode = e.target.closest("[data-ai-copy]");
    if (copyCode) {
      const pre = copyCode.closest(".ai-code")?.querySelector("pre code");
      if (pre) copyOut(pre.textContent || "");
      return;
    }
    const copyMsg = e.target.closest("[data-ai-copy-msg]");
    if (copyMsg) {
      const i = Number(copyMsg.closest(".ai-msg")?.dataset.i);
      const m = ai.messages[i];
      if (m) copyOut(m.content || "");
      return;
    }
    const regen = e.target.closest("[data-ai-regen]");
    if (regen) { regenerate(); return; }
    const fill = e.target.closest("[data-ai-fill]");
    if (fill) {
      v.input.value = fill.dataset.aiFill;
      v.input.focus();
      autosize();
      return;
    }
  });
  v.ctxHost.addEventListener("click", (e) => {
    if (e.target.closest("[data-ai-rmctx]")) { ai.pendingCtx = null; paintPendingCtx(); }
  });
  v.input.addEventListener("input", autosize);

  function autosize() {
    v.input.style.height = "auto";
    v.input.style.height = Math.min(220, Math.max(74, v.input.scrollHeight)) + "px";
  }
  v.autosize = autosize;

  paintPendingCtx();
  paintMessages();
  updateStatus();
  updateSide();
  renderSessions();
  // 技能索引（约 220 KB）只在 AI 页载入；载入后刷新参考文档列表
  loadSkills().then(() => {
    buildDocIndex();
    if (ai.view === v) { updateSide(); paintDocs(); }
  }).catch(() => { paintDocs(); });
}

function copyOut(text) {
  if (ai.api?.copyText) ai.api.copyText(text);
  else navigator.clipboard?.writeText(text).catch(() => {});
}

/* ---------- 历史会话：列表渲染与切换 ---------- */

function fmtSessTime(t) {
  const d = new Date(Number(t) || Date.now());
  const now = new Date();
  const p = (n) => String(n).padStart(2, "0");
  const hm = `${p(d.getHours())}:${p(d.getMinutes())}`;
  return d.toDateString() === now.toDateString() ? hm : `${p(d.getMonth() + 1)}-${p(d.getDate())} ${hm}`;
}

function renderSessions() {
  const v = ai.view;
  if (!v || !v.sessList) return;
  if (v.sessCount) v.sessCount.textContent = ai.sessions.length ? `${ai.sessions.length} 个` : "";
  if (!ai.sessions.length) {
    v.sessList.innerHTML = `<p class="muted ai-sess-empty">暂无历史会话。发送第一条消息后自动保存到本机，按首条提问命名，刷新或关闭浏览器后可在这里点回。</p>`;
    return;
  }
  v.sessList.innerHTML = ai.sessions.map((s) => {
    const on = s.id === ai.activeId;
    const q = (s.messages || []).filter((m) => m.role === "user").length;
    const n = (s.messages || []).length;
    return `<div class="ai-sess${on ? " on" : ""}">
      <button type="button" class="ai-sess-main" data-ai-sess-open="${esc(s.id)}" title="${esc(s.title)} · ${fmtSessTime(s.updatedAt)}">
        <span class="ai-sess-t">${esc(s.title)}</span>
        <span class="ai-sess-m">${fmtSessTime(s.updatedAt)} · ${q} 问 · ${n} 条</span>
      </button>
      <button type="button" class="ai-sess-del" data-ai-sess-del="${esc(s.id)}" title="删除该会话">${icon("close", 12)}</button>
    </div>`;
  }).join("");
}

function switchSession(id) {
  if (ai.sending) { ai.api?.toast?.("正在生成，先停止再切换会话"); return; }
  const s = ai.sessions.find((x) => x.id === id);
  if (!s || id === ai.activeId) return;
  ai.activeId = s.id;
  ai.messages = s.messages;
  ai.pendingCtx = null;
  ai.autoRounds = 0;
  ai.callRounds = 0;
  saveSessions();
  const v = ai.view;
  if (v) {
    v.input.value = "";
    v.autosize?.();
    paintPendingCtx();
    paintMessages();
    setSending(false);
    renderSessions();
    v.input.focus();
  }
}

function newSession() {
  if (ai.sending) { ai.api?.toast?.("正在生成，先停止再新建对话"); return; }
  if (!ai.activeId && !ai.messages.length) { ai.view?.input?.focus(); return; }
  ai.activeId = null;
  ai.messages = [];
  ai.pendingCtx = null;
  ai.autoRounds = 0;
  ai.callRounds = 0;
  saveSessions();
  const v = ai.view;
  if (v) {
    v.input.value = "";
    v.autosize?.();
    paintPendingCtx();
    paintMessages();
    setSending(false);
    renderSessions();
    v.input.focus();
  }
}

function deleteSession(id) {
  if (ai.sending) { ai.api?.toast?.("正在生成，先停止再删除会话"); return; }
  const i = ai.sessions.findIndex((s) => s.id === id);
  if (i < 0) return;
  ai.sessions.splice(i, 1);
  if (ai.activeId === id) {
    ai.activeId = null;
    ai.messages = [];
    ai.pendingCtx = null;
    const v = ai.view;
    if (v) {
      paintPendingCtx();
      paintMessages();
      setSending(false);
    }
  }
  saveSessions();
  renderSessions();
  ai.api?.toast?.("会话已删除");
}

function paintPendingCtx() {
  const v = ai.view; if (!v) return;
  v.ctxHost.innerHTML = ai.pendingCtx
    ? `<div class="ai-pending">${ctxChipHtml(ai.pendingCtx, true)}<span class="muted">发送后作为本次消息的「操作台上下文」</span></div>`
    : "";
  updateSide();
}

function paintMessages(keepScroll = false) {
  const v = ai.view; if (!v) return;
  const prevTop = v.msgsEl.scrollTop;
  if (!ai.messages.length) {
    v.msgsEl.innerHTML = welcomeHtml();
    v.msgsEl.scrollTop = 0;
    return;
  }
  v.msgsEl.innerHTML = ai.messages.map((m, i) => msgHtml(m, i)).join("");
  v.msgsEl.scrollTop = keepScroll ? prevTop : v.msgsEl.scrollHeight;
}

let rafPending = false;
function schedulePaint() {
  if (rafPending) return;
  rafPending = true;
  requestAnimationFrame(() => {
    rafPending = false;
    const v = ai.view; if (!v) return;
    const nearBottom = v.msgsEl.scrollHeight - v.msgsEl.scrollTop - v.msgsEl.clientHeight < 120;
    v.msgsEl.innerHTML = ai.messages.map((m, i) => msgHtml(m, i)).join("");
    if (nearBottom) v.msgsEl.scrollTop = v.msgsEl.scrollHeight;
  });
}

function updateStatus() {
  const v = ai.view; if (!v) return;
  const c = ai.cfg;
  const ready = cfgReady(c);
  v.status.innerHTML = ready
    ? `<span class="ai-dot ok"></span><b>${esc(c.model)}</b><span class="muted">${esc(hostOf(c.baseUrl))}${c.useProxy ? " · 本机代理" : " · 浏览器直连"}</span>`
    : `<span class="ai-dot warn"></span><span>尚未配置模型接口</span>`;
  if (!ready) {
    v.banner.hidden = false;
    v.banner.innerHTML = `<span>${icon("info", 15)} 还没有可用的模型接口：点右侧添加供应商（接口地址、API Key 与模型名，配置只存本机）。</span><button type="button" class="btn btn-tonal btn-sm" id="aiBannerCfg">${icon("tune", 14)} 去配置</button>`;
    v.banner.querySelector("#aiBannerCfg").addEventListener("click", () => openConfig());
  } else {
    v.banner.hidden = true;
    v.banner.innerHTML = "";
  }
  const csN = (c.customSkills || []).filter((s) => s && s.enabled !== false).length;
  const mcpOn = (c.mcpServers || []).filter((s) => s && s.enabled !== false);
  const mcpTools = mcpOn.reduce((a, s) => a + (Array.isArray(s.tools) ? s.tools.length : 0), 0);
  const activeP = (c.providers || []).find((p) => p && p.id === c.activeProviderId);
  v.sideCfg.innerHTML = `
    <div class="ai-kv"><span>供应商</span><b title="${esc(c.providers && c.providers.length ? `共 ${c.providers.length} 个，点击切换` : "未添加")}">${activeP ? esc(activeP.name || "未命名供应商") : "未添加"}</b></div>
    <div class="ai-kv"><span>接口</span><b title="${esc(c.baseUrl)}">${esc(hostOf(c.baseUrl))}</b></div>
    <div class="ai-kv"><span>模型</span><b>${esc(c.model || "—")}</b></div>
    <div class="ai-kv"><span>API Key</span><b>${c.apiKey ? "已保存（仅本机）" : (isLocalBase(c.baseUrl) ? "本机接口，可留空" : "未填写")}</b></div>
    <div class="ai-kv"><span>转发</span><b>${c.useProxy ? "本机 /api/ai/chat → 上游" : "浏览器直连上游"}</b></div>
    <div class="ai-kv"><span>温度</span><b>${esc(String(c.temperature ?? 0.3))}${Number(c.maxTokens) > 0 ? ` · 上限 ${esc(String(c.maxTokens))} tokens` : ""}</b></div>
    <div class="ai-kv"><span>自定义技能</span><b>${csN ? `${csN} 个已启用` : "未添加"}</b></div>
    <div class="ai-kv"><span>MCP</span><b>${mcpOn.length ? `${mcpOn.length} 个已启用 · ${mcpTools} 个工具` : "未添加"}</b></div>`;
  updateSide();
}

/** 按最新配置刷新输入框技能下拉（自定义技能增删、启用/停用后调用） */
function paintSkillSelect() {
  const v = ai.view;
  if (!v || !v.skillSel) return;
  const opts = skillOptions();
  v.skillSel.innerHTML = opts.map((s) => `<option value="${esc(s.id)}">${esc(s.label)}</option>`).join("");
  if (opts.some((s) => s.id === ai.skillId)) v.skillSel.value = ai.skillId;
  else { ai.skillId = "auto"; v.skillSel.value = "auto"; }
  updateSide();
}

function hostOf(u) {
  try { const x = new URL(normalizeBase(u)); return x.host + (x.pathname && x.pathname !== "/" ? x.pathname : ""); }
  catch { return String(u || "—"); }
}

function updateSide() {
  const v = ai.view; if (!v) return;
  const id = v.skillSel.value;
  const cs = id !== "auto" ? findCustomSkill(id) : null;
  if (id === "auto") {
    v.skillNote.textContent = ai.pendingCtx ? "自动分诊（按题面 / 上下文关键词命中技能）" : "自动分诊（solve-challenge + 关键词命中方向）";
    v.sideSkill.innerHTML = `当前为 <b>自动分诊</b>：每次请求先注入 <code>solve-challenge</code> 调度总纲，再按消息与上下文里的关键词（如 RSA→Crypto、pcap→Forensics、栈溢出→Pwn）补上对应方向的 <code>SKILL.md</code> 全文。参考文档默认不注入，由模型用 <code>[[LOAD: 分类/文件.md]]</code> 按需请求，或在右侧手动勾选。`;
    const autoCustom = (ai.cfg.customSkills || []).filter((s) => s && s.enabled !== false && s.auto);
    if (autoCustom.length) v.sideSkill.innerHTML += `<br>另会附加 ${autoCustom.length} 个勾选了「自动注入」的自定义技能：${autoCustom.map((s) => esc(s.name || s.id)).join("、")}。`;
  } else if (cs) {
    v.skillNote.textContent = `自定义技能：${cs.name || id}`;
    v.sideSkill.innerHTML = `当前使用自定义技能 <b>${esc(cs.name || id)}</b>：每次请求都会把你编写的技能正文（${esc(String(cs.body || "").length)} 字）注入系统提示${cs.desc ? `；简介：${esc(cs.desc)}` : ""}。可在「AI 设置 → 技能」里编辑或停用。`;
  } else {
    v.skillNote.textContent = `已指定方向：${skillLabelOf(id)}`;
    const n = ai.skillCache?.[id]?.docs?.length;
    v.sideSkill.innerHTML = id === "solve-challenge"
      ? `当前已指定 <b>solve-challenge 调度总纲</b>：只注入调度方法的 SKILL.md，不预设方向；适合描述还很模糊、需要先侦察分诊的题目。`
      : `当前已指定 <b>${esc(skillLabelOf(id))}</b>：每次请求都会注入 <code>${esc(id)}</code> 的 SKILL.md 全文（ctf-skills 原文，YAML frontmatter 已剥离）${n ? `；右侧可勾选 ${n} 份参考文档全文一并注入` : ""}。`;
  }
  paintDocs();
}

/* ---------- 参考文档（data/ctfrefs.js，按需载入） ---------- */

function currentDocSkill() {
  const v = ai.view;
  const sel = v ? v.skillSel.value : ai.skillId;
  if (sel && sel !== "auto") return sel;
  return ai.lastUsedSkill && ai.lastUsedSkill !== "solve-challenge" ? ai.lastUsedSkill : "ctf-misc";
}

function paintDocs() {
  const v = ai.view; if (!v || !v.docList) return;
  const idx = ai.docIndex;
  const attached = ai.refDocs.map((p) => (idx ? idx.get(p) : null) || { path: p, name: p.split("/").pop(), chars: 0 });
  const total = attached.reduce((a, d) => a + (d.chars || 0), 0);
  v.docCount.textContent = attached.length ? `已附 ${attached.length} 份 · 约 ${(total / 10000).toFixed(1)} 万字` : "未附加";
  if (!idx) { v.docList.innerHTML = `<p class="muted">正在载入技能库…</p>`; return; }
  let html = "";
  if (attached.length) {
    html += `<div class="ai-doc-attached">` + attached.map((d) =>
      `<span class="ai-doc-tag" title="${esc(d.path)}">${esc(d.name)}<button type="button" data-ai-doc-rm="${esc(d.path)}" title="移除">×</button></span>`).join("") + `</div>`;
  }
  const sid = currentDocSkill();
  const cs = findCustomSkill(sid);
  const sk = ai.skillCache?.[sid] || (cs ? customSkillMeta(cs) : null);
  if (cs) {
    html += `<p class="muted">「${esc(sk.label)}」是自定义技能：正文即全文（${sk.chars} 字），没有单独的参考文档。</p>`;
  } else if (sk && sk.docs && sk.docs.length) {
    html += `<div class="ai-doc-head"><b>${esc(sk.label)}</b><span class="muted">${sk.docs.length} 份</span></div>`;
    html += `<div class="ai-doc-items">` + sk.docs.map((d) => {
      const on = ai.refDocs.includes(d.path);
      return `<label class="ai-doc-item${on ? " on" : ""}" title="${esc(d.brief || d.title)}"><input type="checkbox" data-ai-doc="${esc(d.path)}" ${on ? "checked" : ""}><span class="nm">${esc(d.name)}</span><span class="muted">${d.chars}</span></label>`;
    }).join("") + `</div>`;
  } else if (sk) {
    html += `<p class="muted">该技能没有单独的参考文档，SKILL.md 即全文。</p>`;
  }
  v.docList.innerHTML = html;
}

function setRefDoc(path, on) {
  if (!path) return;
  const has = ai.refDocs.includes(path);
  if (on && !has) {
    const idx = ai.docIndex;
    const addChars = (idx && idx.get(path)?.chars) || 0;
    const cur = ai.refDocs.reduce((a, p) => a + ((idx && idx.get(p)?.chars) || 0), 0);
    if (cur + addChars > REFS_BUDGET) {
      ai.api?.toast?.(`参考文档总量上限约 ${Math.round(REFS_BUDGET / 10000)} 万字，请先取消部分已附文档`);
      paintDocs();
      return;
    }
    ai.refDocs.push(path);
  } else if (!on && has) {
    ai.refDocs = ai.refDocs.filter((p) => p !== path);
  }
  saveRefDocs();
  paintDocs();
  const lib = document.querySelector("#aiLibMask");
  if (lib && lib.classList.contains("open")) paintSkillLib();
}

/* 技能库弹窗：浏览 11 个 SKILL.md 与 105 份参考文档，并可勾选附加 */
function openSkillLib(libSkill) {
  let mask = document.querySelector("#aiLibMask");
  if (!mask) {
    mask = document.createElement("div");
    mask.id = "aiLibMask";
    mask.className = "modal-mask";
    document.body.appendChild(mask);
    mask.addEventListener("click", (e) => {
      if (e.target === mask) mask.classList.remove("open");
      const b = e.target.closest("[data-ai-lib-skill]");
      if (b) { mask._libSkill = b.dataset.aiLibSkill; paintSkillLib(); }
      const close = e.target.closest("#aiLibClose");
      if (close) mask.classList.remove("open");
      const use = e.target.closest("#aiLibUse");
      if (use && ai.view) {
        ai.view.skillSel.value = use.dataset.skill;
        ai.skillId = use.dataset.skill;
        updateSide();
        mask.classList.remove("open");
        ai.api?.toast?.(`已切换到：${skillLabelOf(use.dataset.skill)}`);
      }
      const addSkill = e.target.closest("#aiLibAddSkill");
      if (addSkill) { mask.classList.remove("open"); openConfig("skills", "new"); }
      const editSkill = e.target.closest("#aiLibEditSkill");
      if (editSkill) { mask.classList.remove("open"); openConfig("skills", editSkill.dataset.skill); }
      const cb = e.target.closest("[data-ai-lib-doc]");
      if (cb && cb.tagName === "INPUT") setRefDoc(cb.dataset.aiLibDoc, cb.checked);
    });
  }
  mask._libSkill = libSkill || currentDocSkill();
  mask.classList.add("open");
  paintSkillLib();
}

function paintSkillLib() {
  const mask = document.querySelector("#aiLibMask"); if (!mask) return;
  const skills = ai.skillCache;
  if (!skills) {
    mask.innerHTML = `<div class="modal ai-lib-modal"><h2>${icon("book", 20)} 技能库</h2><p class="muted">正在载入技能索引…</p></div>`;
    loadSkills().then(() => { buildDocIndex(); if (mask.classList.contains("open")) paintSkillLib(); paintDocs(); }).catch((e) => {
      mask.innerHTML = `<div class="modal ai-lib-modal"><h2>${icon("book", 20)} 技能库</h2><p class="muted">技能库载入失败：${esc(e.message || String(e))}</p></div>`;
    });
    return;
  }
  const base = ai.skillCache || {};
  const customList = (ai.cfg.customSkills || []).filter((s) => s && s.id);
  const merged = { ...base };
  for (const cs of customList) merged[cs.id] = customSkillMeta(cs);
  const builtinIds = SKILL_OPTIONS.filter((s) => s.id !== "auto" && base[s.id]).map((s) => s.id);
  const ids = builtinIds.concat(customList.map((cs) => cs.id));
  if (!ids.length) {
    mask.innerHTML = `<div class="modal ai-lib-modal"><h2>${icon("book", 20)} 技能库</h2><p class="muted">技能库为空。</p></div>`;
    return;
  }
  let cur = mask._libSkill;
  if (!merged[cur]) cur = ids[0];
  mask._libSkill = cur;
  const sk = merged[cur];
  const attachedN = ai.refDocs.length;
  const attachedChars = ai.refDocs.reduce((a, p) => a + ((ai.docIndex && ai.docIndex.get(p)?.chars) || 0), 0);
  const docsHtml = (sk.docs && sk.docs.length)
    ? sk.docs.map((d) => {
        const on = ai.refDocs.includes(d.path);
        return `<label class="ai-lib-doc${on ? " on" : ""}"><input type="checkbox" data-ai-lib-doc="${esc(d.path)}" ${on ? "checked" : ""}><span class="nm">${esc(d.name)}</span><span class="muted">${d.chars} 字</span><span class="br">${esc(d.brief || d.title)}</span></label>`;
      }).join("")
    : (sk.custom
        ? `<p class="muted">自定义技能的正文即全文，没有单独的参考文档。在「AI 设置 → 技能」中可编辑正文、简介与「自动注入」。</p>`
        : `<p class="muted">该技能没有单独的参考文档（SKILL.md 即全文）。</p>`);
  mask.innerHTML = `
    <div class="modal ai-lib-modal">
      <h2>${icon("book", 20)} 技能库 · ctf-skills + 自定义</h2>
      <p>按 agentskills.io / AntiFox 的 <code>SKILL.md</code> 模板组织：${builtinIds.length} 个内置技能 + ${customList.length} 个自定义技能 + ${docTotal(ai.skillCache)} 份参考文档。勾选参考文档可附加到系统提示（当前已附 <b>${attachedN}</b> 份 · 约 ${(attachedChars / 10000).toFixed(1)} 万字）。</p>
      <div class="ai-lib-grid">
        <div class="ai-lib-list">
          ${ids.map((id) => {
            const s = merged[id];
            const cnt = (s.docs || []).length;
            const meta = s.custom
              ? `自定义 · ${s.chars} 字${s.auto ? " · 自动注入" : ""}`
              : `${id} · ${s.chars} 字 · ${cnt} 份文档`;
            return `<button type="button" class="ai-lib-skill${id === cur ? " on" : ""}" data-ai-lib-skill="${esc(id)}">
              <b>${esc(s.label || id)}${s.custom ? ' <span class="chip ai-mini-chip on">自定义</span>' : ""}</b>
              <span class="muted">${esc(meta)}</span>
            </button>`;
          }).join("")}
        </div>
        <div class="ai-lib-detail">
          <div class="ai-lib-detail-h">
            <div><b>${esc(sk.label || cur)}</b><span class="chip">${sk.custom ? "自定义技能" : esc(cur)}</span><span class="muted">SKILL.md ${sk.chars} 字${sk.license ? " · " + esc(sk.license) : ""}</span></div>
            <button type="button" class="btn btn-tonal btn-sm" id="aiLibUse" data-skill="${esc(cur)}">${icon("check", 13)} ${sk.custom ? "设为当前技能" : "设为当前方向"}</button>
            ${sk.custom ? `<button type="button" class="btn btn-outlined btn-sm" id="aiLibEditSkill" data-skill="${esc(cur)}">${icon("tune", 13)} 在 AI 设置中编辑</button>` : ""}
          </div>
          <p class="ai-lib-desc">${esc(sk.desc || "")}</p>
          <details class="ai-lib-preview" open><summary>${sk.custom ? "技能正文预览" : "SKILL.md 正文预览"}（${sk.chars} 字）</summary><pre>${esc(sk.text)}</pre></details>
          <div class="ai-lib-docs-h">${icon("layers", 13)} 参考文档（${(sk.docs || []).length} 份，勾选后注入全文）</div>
          <div class="ai-lib-docs">${docsHtml}</div>
        </div>
      </div>
      <div class="ai-cfg-actions">
        <button type="button" class="btn btn-outlined btn-sm" id="aiLibAddSkill">＋ 自定义技能</button>
        <span class="muted">已附 ${attachedN} 份 · 约 ${(attachedChars / 10000).toFixed(1)} 万字（上限约 ${Math.round(REFS_BUDGET / 10000)} 万字）</span>
        <span style="flex:1"></span>
        <button type="button" class="btn btn-outlined" id="aiLibClose">关闭</button>
      </div>
    </div>`;
}

function docTotal(cache) {
  if (ai.docIndex) return ai.docIndex.size;
  let n = 0;
  for (const s of Object.values(cache || {})) n += (s.docs || []).length;
  return n;
}

/* ================= 发送 / 生成 ================= */

function lastUserContent() {
  for (let i = ai.messages.length - 1; i >= 0; i--) {
    if (ai.messages[i].role === "user") return ai.messages[i];
  }
  return null;
}

async function sendMessage() {
  const v = ai.view;
  if (!v || ai.sending) return;
  const text = v.input.value.trim();
  const ctx = ai.pendingCtx;
  if (!text && !ctx) { ai.api?.toast?.("先输入题目内容，或从操作台带入输出"); v.input.focus(); return; }
  if (!cfgReady()) {
    ai.api?.toast?.("请先配置模型接口");
    openConfig();
    return;
  }
  const userMsg = { role: "user", content: text || "请分析以上操作台结果，判断下一步怎么走、有没有 flag。", ctx: ctx ? { title: ctx.title, text: ctx.text } : undefined, at: Date.now() };
  ai.messages.push(userMsg);
  ai.pendingCtx = null;
  ai.autoRounds = 0;
  ai.callRounds = 0;
  v.input.value = "";
  v.autosize?.();
  paintPendingCtx();
  // 先落盘用户消息：生成期间刷新页面也能保留会话与上下文
  saveChat();
  renderSessions();
  await runAssistant();
}

async function regenerate() {
  if (ai.sending) return;
  if (!ai.messages.length) return;
  if (!cfgReady()) { ai.api?.toast?.("请先配置模型接口"); openConfig(); return; }
  // 去掉末尾的助手回复（若有），以最后一条用户消息重新生成
  while (ai.messages.length && ai.messages[ai.messages.length - 1].role === "assistant") ai.messages.pop();
  if (!lastUserContent()) return;
  ai.autoRounds = 0;
  ai.callRounds = 0;
  await runAssistant();
}

async function runAssistant() {
  const v = ai.view;
  if (!v) return;
  const lastUser = lastUserContent();
  const ctxText = lastUser?.ctx ? `${lastUser.ctx.title ? lastUser.ctx.title + "\n" : ""}${lastUser.ctx.text || ""}` : "";
  const hint = (lastUser?.content || "") + "\n" + ctxText;

  const asst = { role: "assistant", content: "", reasoning: "", streaming: true, at: Date.now() };
  ai.messages.push(asst);
  schedulePaint();
  setSending(true);

  const ctrl = new AbortController();
  ai.abort = ctrl;
  let followup = false;
  try {
    const { sys, used, docs } = await buildSystemPrompt(ai.skillId, hint);
    asst.skill = used || ai.skillId;
    if (docs && docs.length) asst.docs = docs.slice();
    if (used && used !== "solve-challenge") ai.lastUsedSkill = used;
    const history = buildHistory(lastUser.content, ctxText);
    const messages = [{ role: "system", content: sys }, ...history];
    const payload = {
      model: ai.cfg.model,
      messages,
      stream: true,
      temperature: Number(ai.cfg.temperature) || 0,
    };
    if (Number(ai.cfg.maxTokens) > 0) payload.max_tokens = Number(ai.cfg.maxTokens);

    const res = await postChat(ai.cfg, payload, ctrl.signal);
    if (!res.ok) throw new Error(await readErr(res));

    let dirty = false;
    const flush = () => { if (!dirty) return; dirty = false; schedulePaint(); };
    await consumeStream(res, (d) => { asst.content += d; dirty = true; schedulePaint(); }, (r) => {
      asst.reasoning += r;
      if (asst.reasoning.length > THINK_LIMIT) asst.reasoning = asst.reasoning.slice(-THINK_LIMIT);
      dirty = true; schedulePaint();
    });
    if (!asst.content && !asst.reasoning) {
      asst.content = "（模型没有返回内容：可能是 max_tokens 太小、内容被安全策略拦截，或接口返回了空流。）";
    } else if (asst.content) {
      // ① 处理模型在回复末尾给出的 [[LOAD: 分类/文件.md]]：自动载入参考文档并续答
      const ex = extractLoadDirectives(asst.content);
      const added = ex.valid.filter((p) => !ai.refDocs.includes(p));
      const notes = [];
      if (added.length) {
        ai.refDocs.push(...added.slice(0, 3));
        saveRefDocs();
        asst.docs = Array.from(new Set([...(asst.docs || []), ...added.slice(0, 3)]));
        if (ai.autoRounds < AUTO_LOAD_MAX) {
          ai.autoRounds++;
          notes.push(`📎 已自动载入参考文档：${added.map((p) => "`" + p + "`").join("、")}（上限 ${AUTO_LOAD_MAX} 轮，继续分析…）`);
          followup = true;
        } else {
          notes.push(`📎 自动续答已达 ${AUTO_LOAD_MAX} 轮上限：${added.map((p) => "`" + p + "`").join("、")} 已加入右侧附加列表，点「重新生成」可带着全文继续。`);
        }
      }
      if (ex.unknown.length) notes.push(`未找到参考文档：${ex.unknown.map((p) => "`" + p + "`").join("、")}（请核对「技能库」里的文档名）`);

      // ② 处理 [[CALL: {...}]]：调用本地工作台工具，把真实执行结果回传续答
      const cx = extractCallDirectives(ex.cleaned);
      const body = cx.cleaned;
      let wantContinue = false;
      if (cx.calls.length || cx.errors.length) {
        const capped = cx.calls.slice(0, MAX_CALLS_PER_ROUND);
        const overflow = cx.calls.length - capped.length;
        const executed = [];
        for (const call of capped) executed.push(await executeToolCall(call));
        for (const msg of cx.errors.slice(0, 3)) {
          executed.push({ tool: "parse", label: "调用指令格式无效", arg: clipStr(msg, 120), ok: false, ms: 0, out: "", cut: false, err: `${msg}；需为单行合法 JSON，例如 [[CALL: {"tool":"search","q":"base64"}]]` });
        }
        if (executed.length) {
          asst.calls = executed;
          const okN = executed.slice(0, capped.length).filter((c) => c.ok).length;
          const parts = [];
          if (capped.length) parts.push(`本地工作台已调用 ${capped.length} 项（${okN} 成功）：${executed.slice(0, capped.length).map((c) => c.label).join("；")}${overflow > 0 ? `（另有 ${overflow} 条超出每轮 ${MAX_CALLS_PER_ROUND} 条上限被忽略）` : ""}`);
          if (cx.errors.length) parts.push(`调用指令格式无效（${cx.errors.slice(0, 3).join("；")}）：需为单行合法 JSON，例如 [[CALL: {"tool":"search","q":"base64"}]]`);
          notes.push("🔧 " + parts.join("；"));
        }
        wantContinue = executed.length > 0;
      }
      if (wantContinue) {
        if (ai.callRounds < MAX_CALL_ROUNDS) {
          ai.callRounds++;
          followup = true;
          notes.push(`结果已回传，继续分析…（本地工具续答第 ${ai.callRounds}/${MAX_CALL_ROUNDS} 轮）`);
        } else {
          notes.push(`已达本地工具自动调用 ${MAX_CALL_ROUNDS} 轮上限，结果见上方调用卡片；如需继续请在输入框追问或点「重新生成」。`);
        }
      }
      asst.content = body + (notes.length ? `${body ? "\n\n" : ""}> ${notes.join("\n> ")}` : "");
    }
  } catch (e) {
    if (e.name === "AbortError") {
      asst.content += (asst.content ? "\n\n" : "") + "_（已停止生成）_";
    } else {
      const msg = e.message || String(e);
      asst.content += (asst.content ? "\n\n" : "") + `**请求失败**：${msg}\n\n排查顺序：①「AI 设置 → 模型」里接口地址与模型名（DeepSeek 为 \`https://api.deepseek.com\` + \`deepseek-chat\`）；② API Key 是否有效、余额是否充足；③ 是否用 \`Start-Windows.bat\` / \`node serve.mjs\` 启动（内置 /api/ai/chat 代理，绕过浏览器 CORS）；④ 换用小一点的上下文重试。`;
    }
  } finally {
    asst.streaming = false;
    ai.sending = false;
    ai.abort = null;
    if (ai.messages.length > MAX_MSGS_PER_SESSION) ai.messages.splice(0, ai.messages.length - MAX_MSGS_PER_SESSION);
    saveChat();
    setSending(false);
    paintMessages();
    renderSessions();
    if (ai.view) paintDocs();
  }
  if (followup) setTimeout(() => { if (!ai.sending) runAssistant(); }, 80);
}

function setSending(on) {
  ai.sending = on;
  const v = ai.view; if (!v) return;
  v.sendBtn.disabled = on;
  v.sendBtn.innerHTML = on ? `${icon("refresh", 14)} 生成中…` : `${icon("play", 14)} 发送`;
  v.stopBtn.hidden = !on;
  v.respBtn.hidden = on || !ai.messages.some((m) => m.role === "user");
  v.input.disabled = false;
}

/* ================= AI 设置（模型 / 技能 Skills / MCP） ================= */

function parseLineMap(text) {
  const raw = String(text || "").trim();
  if (!raw) return {};
  if (raw.startsWith("{")) {
    try {
      const j = JSON.parse(raw);
      if (j && typeof j === "object" && !Array.isArray(j)) {
        const out = {};
        for (const [k, v] of Object.entries(j)) if (String(k).trim()) out[String(k).trim()] = v == null ? "" : String(v);
        return out;
      }
    } catch { /* 退化为按行解析 */ }
  }
  const out = {};
  for (const line of raw.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    const m = t.match(/^([^:=]+?)\s*[:=]\s*(.*)$/);
    if (m) out[m[1].trim()] = m[2].trim();
  }
  return out;
}
function formatLineMap(obj) {
  return Object.entries(obj && typeof obj === "object" && !Array.isArray(obj) ? obj : {})
    .map(([k, v]) => `${k}: ${v === undefined || v === null ? "" : v}`).join("\n");
}
function parseArgs(text) {
  const raw = String(text || "").trim();
  if (!raw) return [];
  if (raw.startsWith("[")) {
    try {
      const j = JSON.parse(raw);
      if (Array.isArray(j)) return j.map((x) => String(x));
    } catch { /* 退化为按行解析 */ }
  }
  return raw.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
}
async function fetchMcpTools(srv) {
  const data = await mcpApi("tools", { server: mcpWire(srv) }, 45000);
  return {
    tools: Array.isArray(data.tools) ? data.tools : [],
    serverInfo: data.serverInfo || {},
    protocolVersion: data.protocolVersion || "",
  };
}

const SKILL_TPL = `---
name: 我的技能
description: 一句话说明这个技能解决什么问题
---

# 我的技能

## 适用场景
- 描述遇到什么类型的题目 / 文件时使用本技能。

## 方法步骤
1. 第一步：先检查什么、用什么工具。
2. 第二步：根据结果分支处理。
3. 第三步：验证结论（flag 必须来自实际输出）。

## 注意事项
- 常见误判与需要避免的做法。
`;

function openConfig(tab = "model", focusSkill = "") {
  let mask = document.querySelector("#aiCfgMask");
  if (!mask) {
    mask = document.createElement("div");
    mask.id = "aiCfgMask";
    mask.className = "modal-mask";
    document.body.appendChild(mask);
    mask.addEventListener("click", (e) => { if (e.target === mask) mask.classList.remove("open"); });
  }
  const c = ai.cfg;
  const draftSkills = cloneJson(Array.isArray(c.customSkills) ? c.customSkills : [], []);
  const draftMcp = cloneJson(Array.isArray(c.mcpServers) ? c.mcpServers : [], []);
  const builtinCount = SKILL_OPTIONS.filter((s) => s.id !== "auto").length;
  const state = { tab: "model", editingSkill: null, editingMcp: null, editingProv: null, skillForm: null, mcpForm: null, provForm: null };

  mask.innerHTML = `
    <div class="modal ai-cfg-modal">
      <h2>${icon("tune", 20)} AI 设置</h2>
      <p>模型接口、自定义技能与 MCP 服务器都只保存在本机浏览器 localStorage，不会写进仓库或随导出分发。</p>
      <div class="ai-cfg-tabs" role="tablist">
        <button type="button" class="ai-cfg-tab" data-cfg-tab="model" role="tab">${icon("cpu", 14)} 模型</button>
        <button type="button" class="ai-cfg-tab" data-cfg-tab="skills" role="tab">${icon("book", 14)} 技能 Skills <span class="cnt" id="aiTabSkillCnt">0</span></button>
        <button type="button" class="ai-cfg-tab" data-cfg-tab="mcp" role="tab">${icon("puzzle", 14)} MCP <span class="cnt" id="aiTabMcpCnt">0</span></button>
      </div>

      <div class="ai-cfg-pane" data-pane="model">
        <div class="ai-prov-bar">
          <button type="button" class="btn btn-tonal btn-sm" id="aiProvAdd">＋ 添加供应商</button>
          <span class="muted">已保存 <b id="aiProvTotal">0</b> 个 · 点卡片即切换并保存，无需重新输入</span>
          <span class="ai-prov-live" id="aiProvLive"></span>
        </div>
        <div id="aiProvList" class="ai-prov-list"></div>
        <div id="aiProvEditor" class="ai-editor" hidden></div>
        <details class="ai-adv">
          <summary>高级设置（温度 / 最大输出 token / 代理转发）</summary>
          <div class="ai-row2" style="margin-top:10px">
            <div class="ai-field">
              <label for="aiCfgTemp">温度（0–2）</label>
              <input type="number" id="aiCfgTemp" value="${esc(String(c.temperature ?? 0.3))}" min="0" max="2" step="0.1">
            </div>
            <div class="ai-field">
              <label for="aiCfgMax">最大输出 token（0=不限）</label>
              <input type="number" id="aiCfgMax" value="${esc(String(c.maxTokens ?? 0))}" min="0" step="128">
            </div>
          </div>
          <label class="ai-check"><input type="checkbox" id="aiCfgProxy" ${c.useProxy ? "checked" : ""}>
            <span>经本机服务代理转发（<code>/api/ai/chat</code>，规避浏览器 CORS；静态托管无后端时自动回退为浏览器直连）</span></label>
        </details>
        <div class="ai-hint">每个供应商各自保存接口地址、API Key 与模型名（仅存本机 localStorage）；点「使用中」以外的卡片即可一键切换，不再要求重新输入。想接入更多工具？切到上方「技能 Skills」添加自己的 Markdown 技能，或「MCP」连接外部 MCP 服务器（Streamable HTTP / stdio）。</div>
      </div>

      <div class="ai-cfg-pane" data-pane="skills" hidden>
        <div class="ai-pane-desc">内置 <b>ctf-skills</b>（${builtinCount} 个 SKILL.md + 105 份参考文档）之外，可添加自己的 <b>Skills</b>：每个技能是一段 Markdown 指令（兼容 agentskills.io / SKILL.md 模板，导入时自动解析 YAML frontmatter 的 name / description）。保存后出现在输入框技能下拉的「自定义 · 名称」；勾选「自动注入」的技能在任何方向下都会追加到系统提示。</div>
        <div class="ai-skill-bar">
          <button type="button" class="btn btn-tonal btn-sm" id="aiSkillAdd">＋ 新建技能</button>
          <button type="button" class="btn btn-outlined btn-sm" id="aiSkillImportBtn">${icon("upload", 14)} 导入 SKILL.md</button>
          <input type="file" id="aiSkillImportFile" accept=".md,.markdown,.txt,text/markdown,text/plain" multiple hidden>
          <span class="muted">内置 ${builtinCount} 个 · 自定义 <b id="aiSkillCount">0</b> 个</span>
        </div>
        <div id="aiSkillList" class="ai-list"></div>
        <div id="aiSkillEditor" class="ai-editor" hidden></div>
        <div class="ai-cfg-status" id="aiSkillStatus"></div>
      </div>

      <div class="ai-cfg-pane" data-pane="mcp" hidden>
        <div class="ai-pane-desc">添加 <b>MCP（Model Context Protocol）</b> 服务器，把外部工具接入 AI 助手。支持两种传输：<b>Streamable HTTP</b>（填远程 URL，经本机服务转发）与 <b>stdio</b>（填本机命令，由本机服务启动进程，如 <code>npx -y @modelcontextprotocol/server-filesystem D:\\CTF</code>）。保存后点「检测 / 获取工具」，工具会写进系统提示，助手用 <code>[[CALL: {"tool":"mcp","server":"…","name":"…","args":{…}}]]</code> 真实调用并回传结果。需要本机服务（<code>Start.py</code> / <code>serve.mjs</code>）在线；配置只保存在本机。</div>
        <div class="ai-skill-bar">
          <button type="button" class="btn btn-tonal btn-sm" id="aiMcpAdd">＋ 添加 MCP 服务器</button>
          <span class="muted">已启用 <b id="aiMcpOn">0</b> / 共 <b id="aiMcpTotal">0</b> 个</span>
        </div>
        <div id="aiMcpList" class="ai-list"></div>
        <div id="aiMcpEditor" class="ai-editor" hidden></div>
        <div class="ai-cfg-status" id="aiMcpStatus"></div>
      </div>

      <div class="ai-cfg-status" id="aiCfgStatus"></div>
      <div class="ai-cfg-actions">
        <button type="button" class="btn btn-outlined" id="aiCfgTest">${icon("refresh", 15)} 检测连接</button>
        <span style="flex:1"></span>
        <button type="button" class="btn btn-text" id="aiCfgCancel">取消</button>
        <button type="button" class="btn btn-filled" id="aiCfgSave">${icon("check", 15)} 保存</button>
      </div>
      <p class="ai-cfg-note">提示：模型只负责推理与写脚本；附件解析、解压、流量等仍由操作台的本地操作完成，不需要把原始文件发给模型。MCP 工具经本机服务执行：stdio 服务器会启动你填写的本机命令（仅本机回环服务可访问），HTTP 服务器由本机服务代为请求。</p>
    </div>`;
  mask.classList.add("open");

  const q = (id) => mask.querySelector("#" + id);
  const elText = (id) => (q(id)?.value ?? "").trim();
  const setStatus = (text, cls = "") => {
    const el = q("aiCfgStatus");
    if (!el) return;
    el.className = "ai-cfg-status " + cls;
    el.textContent = text;
  };
  const setSkillStatus = (text, cls = "") => {
    const el = q("aiSkillStatus");
    if (!el) return;
    el.className = "ai-cfg-status " + cls;
    el.textContent = text;
  };
  const setMcpStatus = (text, cls = "") => {
    const el = q("aiMcpStatus");
    if (!el) return;
    el.className = "ai-cfg-status " + cls;
    el.textContent = text;
  };
  const showTab = (t) => {
    if (!["model", "skills", "mcp"].includes(t)) t = "model";
    state.tab = t;
    mask.querySelectorAll("[data-cfg-tab]").forEach((b) => {
      const on = b.dataset.cfgTab === t;
      b.classList.toggle("on", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
    });
    mask.querySelectorAll("[data-pane]").forEach((p) => { p.hidden = p.dataset.pane !== t; });
    const testBtn = q("aiCfgTest");
    if (testBtn) testBtn.hidden = t !== "model";
    const st = q("aiCfgStatus");
    if (st && t !== "model") { st.textContent = ""; st.className = "ai-cfg-status"; }
  };

  const readAdvanced = () => ({
    temperature: Math.min(2, Math.max(0, Number(q("aiCfgTemp")?.value) || 0)),
    maxTokens: Math.max(0, Math.floor(Number(q("aiCfgMax")?.value) || 0)),
    useProxy: !!q("aiCfgProxy")?.checked,
  });
  const activeProv = () => {
    const list = Array.isArray(ai.cfg.providers) ? ai.cfg.providers : [];
    return list.find((p) => p && p.id === ai.cfg.activeProviderId) || null;
  };
  const readForm = () => {
    // 供应商编辑器打开时读取表单，否则读取当前使用中的供应商
    if (state.editingProv !== null && q("aiProvBase")) {
      return { baseUrl: elText("aiProvBase"), apiKey: elText("aiProvKey"), model: elText("aiProvModel"), ...readAdvanced() };
    }
    const p = activeProv();
    return {
      baseUrl: p ? p.baseUrl : String(ai.cfg.baseUrl || ""),
      apiKey: p ? p.apiKey : String(ai.cfg.apiKey || ""),
      model: p ? p.model : String(ai.cfg.model || ""),
      ...readAdvanced(),
    };
  };
  /** 把当前使用中的供应商同步到顶层字段（发送请求、侧栏、状态栏都读顶层） */
  const syncActiveProvider = () => {
    const p = activeProv();
    if (!p) return;
    ai.cfg.activeProviderId = p.id;
    ai.cfg.baseUrl = p.baseUrl;
    ai.cfg.apiKey = p.apiKey;
    ai.cfg.model = p.model;
  };
  const persistProviders = () => {
    syncActiveProvider();
    saveCfg(ai.cfg);
    updateStatus();
  };

  /* ---------- 供应商（API 配置）列表 ---------- */
  const paintProvList = () => {
    const el = q("aiProvList");
    if (!el) return;
    const list = Array.isArray(ai.cfg.providers) ? ai.cfg.providers : [];
    if (q("aiProvTotal")) q("aiProvTotal").textContent = String(list.length);
    const cur = activeProv();
    if (q("aiProvLive")) {
      q("aiProvLive").innerHTML = cur
        ? `<span class="ai-dot ok"></span> 直连生效 · ${esc(cur.name)}${cur.model ? " · " + esc(cur.model) : ""}`
        : `<span class="ai-dot warn"></span> 尚未选择供应商`;
    }
    if (!list.length) {
      el.innerHTML = `<p class="ai-empty">还没有供应商。点「＋ 添加供应商」，填好名称、接口地址、API Key 与模型名后保存即可一键切换。</p>`;
      return;
    }
    el.innerHTML = list.map((p, i) => {
      const on = cur && p.id === cur.id;
      const letter = (String(p.name || "?").trim()[0] || "?").toUpperCase();
      return `<div class="ai-prov${on ? " on" : ""}" data-prov-card="${i}">
        <span class="ai-prov-ico">${esc(letter)}</span>
        <div class="ai-prov-main">
          <div class="ai-prov-nm"><b>${esc(p.name || "未命名供应商")}</b>${on ? `<span class="ai-prov-badge"><span class="ai-dot ok"></span> 使用中</span>` : ""}</div>
          <div class="ai-prov-url">${esc(p.baseUrl || "（未填接口地址）")}</div>
          <div class="ai-prov-meta">模型 ${esc(p.model || "—")} · ${p.apiKey ? "Key 已保存" : (isLocalBase(p.baseUrl) ? "本机接口，可留空 Key" : "未填写 Key")}</div>
        </div>
        <div class="ai-prov-ops">
          <button type="button" class="ai-icon-btn" data-prov-edit="${i}" title="编辑">${icon("tune", 14)}</button>
          <button type="button" class="ai-icon-btn" data-prov-del="${i}" title="删除">${icon("trash", 14)}</button>
        </div>
      </div>`;
    }).join("");
  };
  const openProvEditor = (which) => {
    let form;
    const blank = { id: "", name: "", baseUrl: "", apiKey: "", model: "" };
    if (which === "new") {
      const preset = AI_PRESETS[0];
      form = { ...blank, baseUrl: preset ? preset.baseUrl : "https://api.deepseek.com", model: preset ? preset.model : "deepseek-chat" };
    } else {
      const idx = Number(which);
      const src = ai.cfg.providers[idx];
      if (!src) return;
      form = { ...blank, ...src };
    }
    state.editingProv = which === "new" ? "new" : Number(which);
    state.provForm = form;
    const ed = q("aiProvEditor");
    ed.hidden = false;
    ed.innerHTML = `
      <div class="ai-editor-h">${which === "new" ? "添加供应商" : "编辑供应商：" + esc(form.name || form.id)}</div>
      <div class="ai-presets">
        ${AI_PRESETS.map((p) => `<button type="button" class="btn btn-outlined btn-sm" data-ai-preset="${esc(p.id)}">${esc(p.name)}</button>`).join("")}
      </div>
      <div class="ai-row-skill">
        <div class="ai-field"><label for="aiProvName">名称（显示在列表中）</label><input type="text" id="aiProvName" value="${esc(form.name || "")}" placeholder="如：DeepSeek" spellcheck="false" autocomplete="off"></div>
        <div class="ai-field"><label for="aiProvModel">模型</label><input type="text" id="aiProvModel" value="${esc(form.model || "")}" placeholder="deepseek-chat" spellcheck="false" autocomplete="off"></div>
      </div>
      <div class="ai-field">
        <label for="aiProvBase">接口地址（Base URL）</label>
        <input type="text" id="aiProvBase" value="${esc(form.baseUrl || "")}" placeholder="https://api.deepseek.com" spellcheck="false" autocomplete="off">
        <div class="ai-hint">填到 <code>/v1</code> 即可，也可直接填完整的 <code>…/chat/completions</code>。本机模型可填 <code>http://127.0.0.1:11434/v1</code>。</div>
      </div>
      <div class="ai-field">
        <label for="aiProvKey">API Key</label>
        <input type="password" id="aiProvKey" value="${esc(form.apiKey || "")}" placeholder="sk-…（本机接口可留空）" spellcheck="false" autocomplete="off">
        <div class="ai-hint">仅保存在本机浏览器 localStorage；每个供应商各自保存，切换时不需要重新输入。</div>
      </div>
      <div class="ai-editor-actions">
        <button type="button" class="btn btn-filled btn-sm" id="aiProvApply">${icon("check", 14)} 保存并启用</button>
        <button type="button" class="btn btn-outlined btn-sm" id="aiProvTestBtn">${icon("refresh", 14)} 测试连接</button>
        <button type="button" class="btn btn-text btn-sm" id="aiProvCancel">取消</button>
      </div>`;
    setStatus("");
    try { q("aiProvName").focus(); } catch { /* ignore */ }
  };
  const closeProvEditor = () => {
    const ed = q("aiProvEditor");
    if (ed) { ed.hidden = true; ed.innerHTML = ""; }
    state.editingProv = null;
    state.provForm = null;
  };
  const readProvForm = () => {
    const baseEl = q("aiProvBase");
    if (!baseEl) return null;
    const baseUrl = elText("aiProvBase");
    const model = elText("aiProvModel");
    if (!normalizeBase(baseUrl)) { setStatus("请填写接口地址（以 http:// 或 https:// 开头）。", "err"); baseEl.focus(); return null; }
    if (!model) { setStatus("请填写模型名。", "err"); q("aiProvModel")?.focus(); return null; }
    const prev = state.provForm || {};
    const apiKey = (q("aiProvKey")?.value || "").trim();
    if (!apiKey && !isLocalBase(baseUrl)) { setStatus("非本机接口需要填写 API Key。", "err"); q("aiProvKey")?.focus(); return null; }
    const isNew = state.editingProv === "new";
    let id = prev.id || "";
    if (isNew || !id) {
      id = newId("prov");
      while (ai.cfg.providers.some((p) => p.id === id)) id = newId("prov");
    }
    let name = elText("aiProvName");
    if (!name) {
      const preset = AI_PRESETS.find((x) => normalizeBase(x.baseUrl) === normalizeBase(baseUrl));
      name = preset ? preset.name : (hostOf(baseUrl) || "供应商 " + (ai.cfg.providers.length + 1));
    }
    return { id, name, baseUrl, apiKey, model };
  };
  const applyProvEditor = () => {
    const form = readProvForm();
    if (!form) return false;
    const isNew = state.editingProv === "new";
    const editIdx = isNew ? -1 : Number(state.editingProv);
    if (!ai.cfg.providers.some((p) => p.id === form.id)) ai.cfg.providers.push(form);
    else {
      const idx = ai.cfg.providers.findIndex((p) => p.id === form.id);
      ai.cfg.providers[idx >= 0 ? idx : Math.max(0, editIdx)] = form;
    }
    ai.cfg.activeProviderId = form.id;
    closeProvEditor();
    persistProviders();
    paintProvList();
    setStatus(`供应商「${form.name}」已保存并设为使用中（仅本机）。`, "ok");
    return true;
  };
  const switchProvider = (i) => {
    const p = ai.cfg.providers[i];
    if (!p) return;
    if (state.editingProv !== null) closeProvEditor();
    ai.cfg.activeProviderId = p.id;
    persistProviders();
    paintProvList();
    setStatus(`已切换到供应商「${p.name}」并保存；当前模型：${p.model}。`, "ok");
  };
  const testProvForm = async () => {
    const form = readProvForm();
    if (!form) return;
    const btn = q("aiProvTestBtn");
    if (btn) btn.disabled = true;
    setStatus("正在请求模型…", "");
    try {
      const r = await testConnection({ ...form, ...readAdvanced() });
      setStatus(`连接正常 · ${r.ms} ms${r.reply ? " · 回复：" + r.reply : ""}`, "ok");
    } catch (e) {
      setStatus(`连接失败：${(e && e.message) || e}`, "err");
    } finally { if (btn) btn.disabled = false; }
  };

  /* ---------- 自定义技能 ---------- */
  const paintSkillList = () => {
    const el = q("aiSkillList");
    if (!el) return;
    if (q("aiSkillCount")) q("aiSkillCount").textContent = String(draftSkills.length);
    if (q("aiTabSkillCnt")) q("aiTabSkillCnt").textContent = String(draftSkills.filter((s) => s && s.enabled !== false).length);
    if (!draftSkills.length) {
      el.innerHTML = `<p class="ai-empty">还没有自定义技能。点「＋ 新建技能」手写一个，或「导入 SKILL.md」把已有的技能文件（带 YAML frontmatter 的 name / description）加进来。</p>`;
      return;
    }
    el.innerHTML = draftSkills.map((s, i) => `
      <div class="ai-item${s.enabled === false ? " off" : ""}">
        <div class="ai-item-main">
          <div class="ai-item-t"><b>${esc(s.name || "未命名技能")}</b><span class="chip ai-mini-chip">${esc(s.id || "")}</span>${s.auto ? '<span class="chip ai-mini-chip on">自动注入</span>' : ""}${s.enabled === false ? '<span class="chip ai-mini-chip">已停用</span>' : ""}</div>
          <div class="ai-item-sub">${esc(s.desc || clipStr(s.body || "", 80) || "（无正文）")} · ${String(s.body || "").length} 字</div>
        </div>
        <div class="ai-item-ops">
          <label class="ai-mini-check" title="启用 / 停用"><input type="checkbox" data-skill-toggle="${i}" ${s.enabled !== false ? "checked" : ""}><span>启用</span></label>
          <label class="ai-mini-check" title="自动注入：任何方向下都追加到系统提示"><input type="checkbox" data-skill-auto="${i}" ${s.auto ? "checked" : ""}><span>自动</span></label>
          <button type="button" class="btn btn-text btn-sm" data-skill-edit="${i}">编辑</button>
          <button type="button" class="btn btn-text btn-sm" data-skill-del="${i}">删除</button>
        </div>
      </div>`).join("");
  };
  const openSkillEditor = (which) => {
    let idx = -1, form;
    if (which === "new") {
      form = { id: "", name: "", desc: "", body: "", enabled: true, auto: false };
    } else {
      idx = Number(which);
      const src = draftSkills[idx];
      if (!src) return;
      form = cloneJson(src, { id: "", name: "", desc: "", body: "", enabled: true, auto: false });
    }
    state.editingSkill = which === "new" ? "new" : idx;
    state.skillForm = form;
    const ed = q("aiSkillEditor");
    ed.hidden = false;
    ed.innerHTML = `
      <div class="ai-editor-h">${which === "new" ? "新建自定义技能" : "编辑技能：" + esc(form.name || form.id)}</div>
      <div class="ai-row-skill">
        <div class="ai-field"><label for="aiSkName">名称</label><input type="text" id="aiSkName" value="${esc(form.name)}" placeholder="如：PDF 隐写检查" spellcheck="false" autocomplete="off"></div>
        <div class="ai-field"><label for="aiSkDesc">简介（可空，显示在列表与提示中）</label><input type="text" id="aiSkDesc" value="${esc(form.desc || "")}" placeholder="一句话说明用途" spellcheck="false" autocomplete="off"></div>
      </div>
      <div class="ai-field">
        <label for="aiSkBody">技能正文（Markdown 指令，将注入系统提示）</label>
        <textarea id="aiSkBody" rows="11" placeholder="写下这个技能的方法、步骤、脚本模板、注意事项……" spellcheck="false">${esc(form.body || "")}</textarea>
        <div class="ai-hint">可点「填入 SKILL.md 模板」快速起稿；也可从文件导入带 YAML frontmatter 的 SKILL.md。</div>
      </div>
      <div class="ai-editor-checks">
        <label class="ai-check"><input type="checkbox" id="aiSkEnabled" ${form.enabled !== false ? "checked" : ""}><span>启用（出现在输入框技能下拉中）</span></label>
        <label class="ai-check"><input type="checkbox" id="aiSkAuto" ${form.auto ? "checked" : ""}><span>自动注入（任何方向 / 自动分诊下都追加到系统提示）</span></label>
        <button type="button" class="btn btn-text btn-sm" id="aiSkTpl">${icon("doc", 13)} 填入 SKILL.md 模板</button>
      </div>
      <div class="ai-editor-actions">
        <button type="button" class="btn btn-filled btn-sm" id="aiSkApply">${icon("check", 14)} 保存技能</button>
        <button type="button" class="btn btn-text btn-sm" id="aiSkCancel">取消</button>
      </div>`;
    setSkillStatus("");
    try { q("aiSkName").focus(); } catch { /* ignore */ }
  };
  const closeSkillEditor = (keepStatus = false) => {
    const ed = q("aiSkillEditor");
    if (ed) { ed.hidden = true; ed.innerHTML = ""; }
    state.editingSkill = null;
    state.skillForm = null;
    if (!keepStatus) setSkillStatus("");
  };
  const applySkillEditor = () => {
    const nameEl = q("aiSkName");
    if (!nameEl) return true;
    const name = nameEl.value.trim();
    const body = (q("aiSkBody")?.value || "").trim();
    if (!name) { setSkillStatus("请填写技能名称。", "err"); nameEl.focus(); return false; }
    if (!body) { setSkillStatus("请填写技能正文（Markdown 指令）。", "err"); q("aiSkBody")?.focus(); return false; }
    const desc = (q("aiSkDesc")?.value || "").trim();
    const enabled = !!q("aiSkEnabled")?.checked;
    const auto = !!q("aiSkAuto")?.checked;
    const isNew = state.editingSkill === "new";
    const editIdx = isNew ? -1 : Number(state.editingSkill);
    let id = (state.skillForm && state.skillForm.id) || "";
    if (!id || (isNew) || !draftSkills.some((s) => s.id === id)) {
      id = newId("custom");
      while (draftSkills.some((s) => s.id === id)) id = newId("custom");
    }
    const rec = { id, name, desc, body, enabled, auto };
    if (!isNew && draftSkills[editIdx]) draftSkills[editIdx] = rec;
    else draftSkills.push(rec);
    closeSkillEditor(true);
    paintSkillList();
    setSkillStatus(`技能「${name}」已${isNew ? "添加" : "更新"}到列表；点下方「保存」后生效。`, "ok");
    return true;
  };
  const importSkillFiles = async (files) => {
    const list = Array.from(files || []);
    if (!list.length) return;
    let added = 0;
    const errs = [];
    for (const f of list) {
      if (f.size > 200 * 1024) { errs.push(`${f.name} 超过 200 KB`); continue; }
      try {
        const txt = await f.text();
        const p = parseSkillMd(txt, f.name);
        if (!String(p.body || "").trim()) { errs.push(`${f.name} 正文为空`); continue; }
        let id = newId("custom");
        while (draftSkills.some((s) => s.id === id)) id = newId("custom");
        draftSkills.push({ id, name: p.name, desc: p.desc, body: p.body, enabled: true, auto: false });
        added++;
      } catch (e) { errs.push(`${f.name}：${(e && e.message) || e}`); }
    }
    if (q("aiSkillImportFile")) q("aiSkillImportFile").value = "";
    paintSkillList();
    if (added) setSkillStatus(`已导入 ${added} 个技能（点下方「保存」后生效）${errs.length ? "；跳过：" + errs.join("；") : ""}`, "ok");
    else if (errs.length) setSkillStatus(`导入失败：${errs.join("；")}`, "err");
  };

  /* ---------- MCP 服务器 ---------- */
  const paintMcpList = () => {
    const el = q("aiMcpList");
    if (!el) return;
    const onN = draftMcp.filter((s) => s && s.enabled !== false).length;
    if (q("aiMcpOn")) q("aiMcpOn").textContent = String(onN);
    if (q("aiMcpTotal")) q("aiMcpTotal").textContent = String(draftMcp.length);
    if (q("aiTabMcpCnt")) q("aiTabMcpCnt").textContent = String(onN);
    if (!draftMcp.length) {
      el.innerHTML = `<p class="ai-empty">还没有 MCP 服务器。点「＋ 添加 MCP 服务器」，可选 Streamable HTTP（填 URL）或 stdio（填本机命令），保存后点「检测 / 获取工具」。</p>`;
      return;
    }
    el.innerHTML = draftMcp.map((s, i) => {
      const tools = Array.isArray(s.tools) ? s.tools : [];
      const names = tools.slice(0, 8).map((t) => t.name).join("、");
      const where = s.transport === "stdio"
        ? `${s.command || ""} ${Array.isArray(s.args) ? s.args.join(" ") : ""}`.trim()
        : (s.url || "");
      const info = s.serverInfo && s.serverInfo.name ? ` · ${s.serverInfo.name}${s.serverInfo.version ? " " + s.serverInfo.version : ""}` : "";
      return `<div class="ai-item${s.enabled === false ? " off" : ""}" data-mcp-item="${i}">
        <div class="ai-item-main">
          <div class="ai-item-t"><b>${esc(s.name || "未命名 MCP")}</b><span class="chip ai-mini-chip">${s.transport === "stdio" ? "stdio" : "HTTP"}</span><span class="chip ai-mini-chip">${esc(s.id || "")}</span>${s.enabled === false ? '<span class="chip ai-mini-chip">已停用</span>' : ""}</div>
          <div class="ai-item-sub"><code>${esc(clipStr(where || "（未填写地址 / 命令）", 90))}</code> · ${tools.length ? `${tools.length} 个工具：${esc(names)}${tools.length > 8 ? "…" : ""}` : "尚未获取工具列表"}${esc(info)}</div>
          <div class="ai-mcp-state" data-mcp-state></div>
        </div>
        <div class="ai-item-ops">
          <label class="ai-mini-check" title="启用 / 停用"><input type="checkbox" data-mcp-toggle="${i}" ${s.enabled !== false ? "checked" : ""}><span>启用</span></label>
          <button type="button" class="btn btn-text btn-sm" data-mcp-test="${i}">${icon("refresh", 13)} 检测 / 获取工具</button>
          <button type="button" class="btn btn-text btn-sm" data-mcp-edit="${i}">编辑</button>
          <button type="button" class="btn btn-text btn-sm" data-mcp-del="${i}">删除</button>
        </div>
      </div>`;
    }).join("");
  };
  const openMcpEditor = (which) => {
    let idx = -1, form;
    const blank = { id: "", name: "", transport: "http", url: "", headers: {}, command: "", args: [], env: {}, enabled: true, tools: [] };
    if (which === "new") {
      form = blank;
    } else {
      idx = Number(which);
      const src = draftMcp[idx];
      if (!src) return;
      form = cloneJson(src, blank);
      if (!Array.isArray(form.tools)) form.tools = [];
    }
    state.editingMcp = which === "new" ? "new" : idx;
    state.mcpForm = form;
    const ed = q("aiMcpEditor");
    ed.hidden = false;
    ed.innerHTML = `
      <div class="ai-editor-h">${which === "new" ? "添加 MCP 服务器" : "编辑 MCP 服务器：" + esc(form.name || form.id)}</div>
      <div class="ai-row-skill">
        <div class="ai-field"><label for="aiMcpName">名称</label><input type="text" id="aiMcpName" value="${esc(form.name || "")}" placeholder="如：本地文件系统" spellcheck="false" autocomplete="off"></div>
        <div class="ai-field"><label for="aiMcpTransport">传输方式</label>
          <select id="aiMcpTransport">
            <option value="http" ${form.transport !== "stdio" ? "selected" : ""}>Streamable HTTP（远程 URL）</option>
            <option value="stdio" ${form.transport === "stdio" ? "selected" : ""}>stdio（本机命令，由本机服务启动）</option>
          </select>
        </div>
      </div>
      <div data-mcp-fields="http" ${form.transport === "stdio" ? "hidden" : ""}>
        <div class="ai-field"><label for="aiMcpUrl">MCP 地址（URL）</label><input type="text" id="aiMcpUrl" value="${esc(form.url || "")}" placeholder="https://example.com/mcp" spellcheck="false" autocomplete="off"></div>
        <div class="ai-field"><label for="aiMcpHeaders">请求头（可选，每行 <code>Name: Value</code>，或 JSON 对象；如 Authorization: Bearer …）</label><textarea id="aiMcpHeaders" rows="2" placeholder="Authorization: Bearer xxxx" spellcheck="false">${esc(formatLineMap(form.headers))}</textarea></div>
      </div>
      <div data-mcp-fields="stdio" ${form.transport === "stdio" ? "" : "hidden"}>
        <div class="ai-field"><label for="aiMcpCommand">启动命令</label><input type="text" id="aiMcpCommand" value="${esc(form.command || "")}" placeholder="npx（Windows 会经 cmd 解析 npx / uvx / python）" spellcheck="false" autocomplete="off"></div>
        <div class="ai-field"><label for="aiMcpArgs">命令参数（每行一个参数，或 JSON 数组）</label><textarea id="aiMcpArgs" rows="3" placeholder="-y&#10;@modelcontextprotocol/server-filesystem&#10;D:\\CTF" spellcheck="false">${esc((form.args || []).join("\n"))}</textarea></div>
        <div class="ai-field"><label for="aiMcpEnv">环境变量（可选，每行 <code>KEY=VALUE</code>，或 JSON 对象）</label><textarea id="aiMcpEnv" rows="2" placeholder="API_KEY=xxxx" spellcheck="false">${esc(formatLineMap(form.env))}</textarea></div>
      </div>
      <div class="ai-editor-checks">
        <label class="ai-check"><input type="checkbox" id="aiMcpEnabled" ${form.enabled !== false ? "checked" : ""}><span>启用（工具写入系统提示，助手可调用）</span></label>
        <span class="muted" id="aiMcpFormTools">${form.tools.length ? `当前已有 ${form.tools.length} 个工具缓存` : "尚未获取工具列表"}</span>
      </div>
      <div class="ai-editor-actions">
        <button type="button" class="btn btn-filled btn-sm" id="aiMcpApply">${icon("check", 14)} 保存 MCP</button>
        <button type="button" class="btn btn-outlined btn-sm" id="aiMcpTestBtn">${icon("refresh", 14)} 测试连接并获取工具</button>
        <button type="button" class="btn btn-text btn-sm" id="aiMcpCancel">取消</button>
      </div>`;
    setMcpStatus("");
    try { q("aiMcpName").focus(); } catch { /* ignore */ }
  };
  const closeMcpEditor = (keepStatus = false) => {
    const ed = q("aiMcpEditor");
    if (ed) { ed.hidden = true; ed.innerHTML = ""; }
    state.editingMcp = null;
    state.mcpForm = null;
    if (!keepStatus) setMcpStatus("");
  };
  const readMcpForm = () => {
    const nameEl = q("aiMcpName");
    if (!nameEl) return null;
    const name = nameEl.value.trim();
    if (!name) { setMcpStatus("请填写服务器名称。", "err"); nameEl.focus(); return null; }
    const tr = q("aiMcpTransport")?.value === "stdio" ? "stdio" : "http";
    const prev = state.mcpForm || {};
    const base = {
      id: prev.id || "",
      name, transport: tr, enabled: !!q("aiMcpEnabled")?.checked,
      tools: Array.isArray(prev.tools) ? prev.tools : [],
    };
    if (prev.serverInfo) base.serverInfo = prev.serverInfo;
    if (tr === "http") {
      const url = elText("aiMcpUrl");
      if (!/^https?:\/\//i.test(url)) { setMcpStatus("MCP 地址需要以 http:// 或 https:// 开头。", "err"); q("aiMcpUrl")?.focus(); return null; }
      base.url = url;
      base.headers = parseLineMap(q("aiMcpHeaders")?.value || "");
      base.command = ""; base.args = []; base.env = {};
    } else {
      const command = elText("aiMcpCommand");
      if (!command) { setMcpStatus("请填写启动命令（如 npx / python）。", "err"); q("aiMcpCommand")?.focus(); return null; }
      base.command = command;
      base.args = parseArgs(q("aiMcpArgs")?.value || "");
      base.env = parseLineMap(q("aiMcpEnv")?.value || "");
      base.url = ""; base.headers = {};
    }
    if (!base.id) {
      base.id = newId("mcp");
      while (draftMcp.some((s) => s.id === base.id)) base.id = newId("mcp");
    }
    return base;
  };
  const applyMcpEditor = () => {
    const form = readMcpForm();
    if (!form) return false;
    const isNew = state.editingMcp === "new";
    const editIdx = isNew ? -1 : Number(state.editingMcp);
    if (!isNew && draftMcp[editIdx]) draftMcp[editIdx] = form;
    else draftMcp.push(form);
    closeMcpEditor(true);
    paintMcpList();
    setMcpStatus(`MCP 服务器「${form.name}」已${isNew ? "添加" : "更新"}到列表；点下方「保存」后生效。`, "ok");
    return true;
  };
  const testMcpInList = async (i, btn) => {
    const s = draftMcp[i];
    if (!s) return;
    const item = btn.closest("[data-mcp-item]");
    const stEl = item ? item.querySelector("[data-mcp-state]") : null;
    const setLocal = (text, cls) => {
      if (!stEl) return;
      stEl.textContent = text;
      stEl.className = "ai-mcp-state" + (cls ? " " + cls : "");
    };
    if (btn) btn.disabled = true;
    setLocal("正在连接并获取工具…", "");
    try {
      const r = await fetchMcpTools(s);
      s.tools = r.tools;
      s.serverInfo = r.serverInfo || {};
      s.protocolVersion = r.protocolVersion || "";
      paintMcpList();
      const info = r.serverInfo && r.serverInfo.name ? `（${r.serverInfo.name}${r.serverInfo.version ? " " + r.serverInfo.version : ""}）` : "";
      setMcpStatus(`「${s.name}」连接成功${info}：${r.tools.length} 个工具${r.tools.length ? "（" + r.tools.slice(0, 6).map((t) => t.name).join("、") + (r.tools.length > 6 ? "…" : "") + "）" : ""}。点下方「保存」后生效。`, "ok");
    } catch (e) {
      if (btn) btn.disabled = false;
      const msg = `失败：${(e && e.message) || e}`;
      setLocal(msg, "err");
      setMcpStatus(`「${s.name}」检测失败：${(e && e.message) || e}`, "err");
    }
  };
  const testMcpForm = async () => {
    const form = readMcpForm();
    if (!form) return;
    const btn = q("aiMcpTestBtn");
    if (btn) btn.disabled = true;
    setMcpStatus("正在连接 MCP 服务器并获取工具列表…", "");
    try {
      const r = await fetchMcpTools(form);
      if (state.mcpForm) {
        state.mcpForm.tools = r.tools;
        state.mcpForm.serverInfo = r.serverInfo || {};
        state.mcpForm.protocolVersion = r.protocolVersion || "";
      }
      if (q("aiMcpFormTools")) q("aiMcpFormTools").textContent = `已获取 ${r.tools.length} 个工具（保存 MCP 时一并写入）`;
      const info = r.serverInfo && r.serverInfo.name ? ` · ${r.serverInfo.name}${r.serverInfo.version ? " " + r.serverInfo.version : ""}` : "";
      const names = r.tools.slice(0, 6).map((t) => t.name).join("、");
      setMcpStatus(`连接成功${info}：${r.tools.length} 个工具${names ? "（" + names + (r.tools.length > 6 ? "…" : "") + "）" : ""}。点「保存 MCP」写入列表。`, "ok");
    } catch (e) {
      setMcpStatus(`连接失败：${(e && e.message) || e}`, "err");
    } finally { if (btn) btn.disabled = false; }
  };

  /* ---------- 检测模型连接 ---------- */
  let testing = false;
  const runTestModel = async () => {
    if (testing) return;
    const cfg = readForm();
    if (!normalizeBase(cfg.baseUrl) || !cfg.model) { showTab("model"); setStatus("先填接口地址与模型名。", "err"); return; }
    if (!cfg.apiKey && !isLocalBase(cfg.baseUrl)) { showTab("model"); setStatus("非本机接口需要填写 API Key。", "err"); return; }
    testing = true;
    const btn = q("aiCfgTest");
    if (btn) btn.disabled = true;
    setStatus("正在请求模型…", "");
    try {
      const r = await testConnection(cfg);
      setStatus(`连接正常 · ${r.ms} ms${r.reply ? " · 回复：" + r.reply : ""}`, "ok");
    } catch (e) {
      setStatus(`连接失败：${(e && e.message) || e}`, "err");
    } finally { testing = false; if (btn) btn.disabled = false; }
  };

  /* ---------- 保存全部（供应商已在操作时即时保存；这里同步高级设置 + 技能 + MCP） ---------- */
  const saveAll = () => {
    if (state.editingProv !== null && q("aiProvEditor") && !q("aiProvEditor").hidden) {
      if (!applyProvEditor()) { showTab("model"); return; }
    }
    if (q("aiSkillEditor") && !q("aiSkillEditor").hidden) {
      if (!applySkillEditor()) { showTab("skills"); return; }
    }
    if (q("aiMcpEditor") && !q("aiMcpEditor").hidden) {
      if (!applyMcpEditor()) { showTab("mcp"); return; }
    }
    const adv = readAdvanced();
    if (!Array.isArray(ai.cfg.providers) || !ai.cfg.providers.length) {
      showTab("model"); setStatus("请先添加一个供应商。", "err"); return;
    }
    syncActiveProvider();
    if (!normalizeBase(ai.cfg.baseUrl)) { showTab("model"); setStatus("请填写接口地址。", "err"); return; }
    if (!ai.cfg.model) { showTab("model"); setStatus("请填写模型名。", "err"); return; }
    const cfg = { ...ai.cfg, ...adv, customSkills: draftSkills, mcpServers: draftMcp };
    ai.cfg = cfg;
    saveCfg(cfg);
    mask.classList.remove("open");
    updateStatus();
    paintSkillSelect();
    paintMessages(true);
    const lib = document.querySelector("#aiLibMask");
    if (lib && lib.classList.contains("open")) paintSkillLib();
    ai.api?.toast?.("AI 设置已保存（仅本机）");
  };

  /* ---------- 事件（委托；每次打开重新赋值，避免重复监听） ---------- */
  mask.onclick = (e) => {
    const el = e.target && e.target.closest ? e.target : null;
    if (!el) return;
    const tabBtn = el.closest("[data-cfg-tab]");
    if (tabBtn) { showTab(tabBtn.dataset.cfgTab); return; }
    if (el.closest("#aiCfgCancel")) { mask.classList.remove("open"); return; }
    if (el.closest("#aiCfgSave")) { saveAll(); return; }
    if (el.closest("#aiCfgTest")) { runTestModel(); return; }
    if (el.closest("#aiProvAdd")) { openProvEditor("new"); return; }
    if (el.closest("#aiProvApply")) { applyProvEditor(); return; }
    if (el.closest("#aiProvCancel")) { closeProvEditor(); setStatus(""); return; }
    if (el.closest("#aiProvTestBtn")) { testProvForm(); return; }
    const pe = el.closest("[data-prov-edit]");
    if (pe) { openProvEditor(Number(pe.dataset.provEdit)); return; }
    const pd = el.closest("[data-prov-del]");
    if (pd) {
      const i = Number(pd.dataset.provDel);
      const p = ai.cfg.providers[i];
      if (!p) return;
      ai.cfg.providers.splice(i, 1);
      if (String(state.editingProv) === String(i)) closeProvEditor();
      if (ai.cfg.activeProviderId === p.id) {
        if (ai.cfg.providers.length) ai.cfg.activeProviderId = ai.cfg.providers[0].id;
        else ai.cfg.activeProviderId = "";
      }
      persistProviders();
      paintProvList();
      setStatus(`已删除供应商「${p.name || p.id}」（仅本机）。`, "ok");
      return;
    }
    const pc = el.closest("[data-prov-card]");
    if (pc) { switchProvider(Number(pc.dataset.provCard)); return; }
    const preset = el.closest("[data-ai-preset]");
    if (preset) {
      const p = AI_PRESETS.find((x) => x.id === preset.dataset.aiPreset);
      if (!p) return;
      if (q("aiProvBase")) q("aiProvBase").value = p.baseUrl;
      if (q("aiProvModel")) q("aiProvModel").value = p.model;
      if (q("aiProvName") && !q("aiProvName").value.trim()) q("aiProvName").value = p.name;
      setStatus(`已填入预设：${p.name}，补上 API Key 后点「保存并启用」。`, "");
      return;
    }
    if (el.closest("#aiSkillAdd")) { openSkillEditor("new"); return; }
    if (el.closest("#aiSkillImportBtn")) { q("aiSkillImportFile")?.click(); return; }
    const se = el.closest("[data-skill-edit]");
    if (se) { openSkillEditor(Number(se.dataset.skillEdit)); return; }
    const sd = el.closest("[data-skill-del]");
    if (sd) {
      const i = Number(sd.dataset.skillDel);
      const s = draftSkills[i];
      if (!s) return;
      draftSkills.splice(i, 1);
      if (String(state.editingSkill) === String(i)) closeSkillEditor(true);
      paintSkillList();
      setSkillStatus(`已删除技能「${s.name || s.id}」；点下方「保存」后生效。`, "ok");
      return;
    }
    if (el.closest("#aiSkApply")) { applySkillEditor(); return; }
    if (el.closest("#aiSkCancel")) { closeSkillEditor(); return; }
    if (el.closest("#aiSkTpl")) {
      const bodyEl = q("aiSkBody");
      if (bodyEl) { bodyEl.value = SKILL_TPL; bodyEl.focus(); }
      const nameEl = q("aiSkName");
      if (nameEl && !nameEl.value.trim()) nameEl.value = "我的技能";
      const descEl = q("aiSkDesc");
      if (descEl && !descEl.value.trim()) descEl.value = "一句话说明这个技能解决什么问题";
      return;
    }
    if (el.closest("#aiMcpAdd")) { openMcpEditor("new"); return; }
    const me = el.closest("[data-mcp-edit]");
    if (me) { openMcpEditor(Number(me.dataset.mcpEdit)); return; }
    const md = el.closest("[data-mcp-del]");
    if (md) {
      const i = Number(md.dataset.mcpDel);
      const s = draftMcp[i];
      if (!s) return;
      draftMcp.splice(i, 1);
      if (String(state.editingMcp) === String(i)) closeMcpEditor(true);
      paintMcpList();
      setMcpStatus(`已删除 MCP 服务器「${s.name || s.id}」；点下方「保存」后生效。`, "ok");
      return;
    }
    const mt = el.closest("[data-mcp-test]");
    if (mt) { testMcpInList(Number(mt.dataset.mcpTest), mt); return; }
    if (el.closest("#aiMcpApply")) { applyMcpEditor(); return; }
    if (el.closest("#aiMcpCancel")) { closeMcpEditor(); return; }
    if (el.closest("#aiMcpTestBtn")) { testMcpForm(); return; }
  };
  mask.onchange = (e) => {
    const el = e.target;
    if (!el || !el.closest) return;
    if (el.id === "aiSkillImportFile") { importSkillFiles(el.files); return; }
    const st = el.closest("[data-skill-toggle]");
    if (st) { const i = Number(st.dataset.skillToggle); if (draftSkills[i]) { draftSkills[i].enabled = st.checked; paintSkillList(); } return; }
    const sa = el.closest("[data-skill-auto]");
    if (sa) { const i = Number(sa.dataset.skillAuto); if (draftSkills[i]) { draftSkills[i].auto = sa.checked; paintSkillList(); } return; }
    const mt = el.closest("[data-mcp-toggle]");
    if (mt) { const i = Number(mt.dataset.mcpToggle); if (draftMcp[i]) { draftMcp[i].enabled = mt.checked; paintMcpList(); } return; }
    if (el.id === "aiMcpTransport") {
      const tr = el.value === "stdio" ? "stdio" : "http";
      mask.querySelectorAll("[data-mcp-fields]").forEach((f) => { f.hidden = f.dataset.mcpFields !== tr; });
      return;
    }
  };

  paintProvList();
  paintSkillList();
  paintMcpList();
  showTab(tab);
  if (focusSkill) {
    showTab("skills");
    if (focusSkill === "new") openSkillEditor("new");
    else {
      const idx = draftSkills.findIndex((s) => s && s.id === focusSkill);
      if (idx >= 0) openSkillEditor(idx);
    }
  }
  setTimeout(() => {
    if (state.tab !== "model") return;
    if (q("aiProvEditor") && !q("aiProvEditor").hidden) {
      const n = q("aiProvName");
      if (n && !n.value.trim()) n.focus();
      return;
    }
    const add = q("aiProvAdd");
    if (add && !activeProv()) add.focus();
  }, 30);
}
