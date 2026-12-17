/*
 * registry.js — 声明式功能注册表（全项目核心）。
 *
 * 一个功能 = 一个 op 对象：
 *   { id, cat, name, desc, params, kind, encode?, decode?, run?, runFile?, detect?, tags? }
 *
 *   kind = 'text'（默认，文本框进出）
 *        | 'file'（需要拖入/选择文件，走 runFile(bytes, p, ctx)）
 *        | 'guide'（命令生成 / 套路速查，输出文本报告）
 *
 *   encode(text, p) / decode(text, p)  双向；只填一向则只显示该方向
 *   run(text, p, ctx)                 单向执行（哈希、分析、识别）
 *   runFile(bytes, p, ctx)            文件分析，返回 { text, html?, files?[] }
 *   detect(text) -> 0..1              一把梭识别置信度
 *
 * 返回值可为字符串，或对象 { text, html, files: [{name, mime, bytes|dataUrl}] }
 * 支持 async（哈希 / 解压）。
 */

export const CATEGORIES = [
  { id: "home",      name: "首页 · 一把梭",   icon: "bolt", pinned: true },
  { id: "onestep",   name: "一键解题 · 全方向", icon: "sparkles", page: "onestep", pinned: true },
  { id: "ai",        name: "AI 解题助手",     icon: "sparkles", page: "ai", pinned: true },
  { id: "base",      name: "Base 系列",       icon: "tag" },
  { id: "text",      name: "文本 / 传输编码", icon: "translate" },
  { id: "fancy",     name: "花式 / CTF 编码", icon: "auto_awesome" },
  { id: "cn",        name: "中文 / 本土编码", icon: "language" },
  { id: "radix",     name: "进制 / 字符集",   icon: "calculate" },
  { id: "analyze",   name: "识别 / 分析 / 爆破", icon: "query_stats" },
  { id: "hash",      name: "哈希 / 校验",     icon: "fingerprint" },
  { id: "imgstego",  name: "图片隐写",        icon: "image" },
  { id: "imgforensic", name: "图像分析 / 取证", icon: "photo_library" },
  { id: "qr",        name: "二维码 / 条码",   icon: "qr_code_2" },
  { id: "audio",     name: "音频隐写 / 分析", icon: "graphic_eq" },
  { id: "video",     name: "动画 / 视频帧",   icon: "movie" },
  { id: "filefmt",   name: "文件格式 / 结构", icon: "description" },
  { id: "archive",   name: "压缩 / 归档",     icon: "folder_zip" },
  { id: "document",  name: "文档 / 办公文件", icon: "article" },
  { id: "traffic",   name: "流量分析",        icon: "travel_explore" },
  { id: "protocol",  name: "协议 / 隧道",     icon: "lan" },
  { id: "log",       name: "日志分析",        icon: "receipt_long" },
  { id: "memory",    name: "内存 / 镜像取证", icon: "memory" },
  { id: "winforensic", name: "Windows 取证",  icon: "computer" },
  { id: "serialize", name: "序列化 / 数据",   icon: "data_object" },
  { id: "crack",     name: "口令 / 字典",     icon: "lock_open" },
  { id: "sandbox",   name: "沙箱 / 脚本速查", icon: "terminal" },
  { id: "scripts",   name: "脚本库 · Misc",   icon: "braces", page: "scripts" },
  { id: "tools",     name: "本地工具索引",    icon: "build", page: "tools" },
  { id: "kb",        name: "套路手册",        icon: "menu_book", page: "kb" },
];

const OPS = new Map();
const OP_LIST = [];

export function register(op) {
  if (!op || !op.id) throw new Error("op 缺少 id");
  if (!op.cat) throw new Error("op 缺少 cat: " + op.id);
  if (!op.kind) op.kind = op.runFile ? "file" : "text";
  if (!op.params) op.params = [];
  if (!op.tags) op.tags = [];
  if (OPS.has(op.id)) {
    // 同一 id 重复注册：后者覆盖（便于变体实现替换）
    const i = OP_LIST.findIndex((o) => o.id === op.id);
    OP_LIST[i] = op;
  } else OP_LIST.push(op);
  OPS.set(op.id, op);
  return op;
}

export function registerAll(list) { list.forEach(register); }

export function getOp(id) { return OPS.get(id) || null; }
export function allOps() { return OP_LIST.slice(); }
export function opsByCat(cat) { return OP_LIST.filter((o) => o.cat === cat); }
export function catById(id) { return CATEGORIES.find((c) => c.id === id) || null; }

export function catCount(cat) {
  if (cat === "home") return 1;
  return OP_LIST.filter((o) => o.cat === cat).length;
}

const norm = (s) => String(s || "").toLowerCase().replace(/\s+/g, "");

export function searchOps(q, limit = 40) {
  const key = norm(q);
  if (!key) return [];
  const scored = [];
  for (const op of OP_LIST) {
    const name = norm(op.name), id = norm(op.id), desc = norm(op.desc), tags = norm((op.tags || []).join(","));
    let score = 0;
    if (id === key || name === key) score = 100;
    else if (id.startsWith(key)) score = 88;
    else if (name.startsWith(key)) score = 84;
    else if (name.includes(key)) score = 70;
    else if (id.includes(key)) score = 62;
    else if (desc.includes(key)) score = 44;
    else if (tags.includes(key)) score = 38;
    if (score) scored.push({ op, score });
  }
  scored.sort((a, b) => b.score - a.score || a.op.name.localeCompare(b.op.name, "zh"));
  return scored.slice(0, limit).map((x) => x.op);
}

/* 统计：供首页展示 */
export function stats() {
  const cats = CATEGORIES.filter((c) => c.id !== "home" && !c.page).length;
  return { ops: OP_LIST.length, cats };
}
