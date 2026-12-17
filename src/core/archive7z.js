/*
 * archive7z.js — 内置 7-Zip（7zz WASM）：全格式清单 / 解包 / 口令爆破 / 完整性校验
 * 资源：public/wasm/7z/（7-Zip 26.00 的 7zz 编译产物，License.txt + unRarLicense.txt 随附）
 *
 * 存在意义：把「RAR / 7z / 固实包 / ZIP-AES」从「本机装 7-Zip 才能解」变成浏览器里直接解。
 * 覆盖格式：7z、RAR/RAR5、ZIP（含 AES-256 / ZipCrypto）、GZIP、BZIP2、XZ、ZSTD、
 *           TAR、CAB、ISO、DMG、WIM、RPM、DEB、XAR、CPIO、LZH、MSI、NSIS、VHD 等。
 * 不联网、不调外部进程、不需要服务端接口。
 */
import { fmtSize, bytePreview, printableRatio, crc32 } from "./util.js";
import { register } from "./registry.js";

/* ================= worker 通道 ================= */

let W = null;
let SEQ = 0;
const PEND = new Map();

function worker() {
  if (W) return W;
  const url = new URL("public/wasm/7z/7z.worker.js", document.baseURI).href;
  W = new Worker(url, { type: "module" });
  W.onmessage = (ev) => {
    const d = ev.data || {};
    if (!d.id) return;              // 预热 / ready 消息
    const p = PEND.get(d.id);
    if (!p) return;
    PEND.delete(d.id);
    clearTimeout(p.timer);
    if (d.error) p.reject(new Error(d.error));
    else p.resolve(d);
  };
  W.onerror = (e) => {
    const err = new Error("7z worker 启动失败：" + (e.message || "需通过 http 服务器打开页面"));
    for (const [, p] of PEND) { clearTimeout(p.timer); p.reject(err); }
    PEND.clear();
    try { W.terminate(); } catch { /* ignore */ }
    W = null;
  };
  return W;
}

/*
 * argv / argvList 二选一；超时后 kill worker 并重建（内存已脏，不复用）。
 * fresh = true：本次结果返回后也重建 worker —— 7zz WASM 单实例连续 callMain 约 450 次后
 * 堆会坏（"memory access out of bounds"），大批量口令爆破必须每批换新实例。
 */
export function call7z({ bytes, name, argv, argvList, stopOnSuccess = false, collect = true, timeout = 180000, fresh = false }) {
  return new Promise((resolve, reject) => {
    let w;
    try { w = worker(); } catch (e) { reject(e); return; }
    const id = ++SEQ;
    const dropWorker = () => { try { W && W.terminate(); } catch { /* ignore */ } W = null; };
    const timer = setTimeout(() => {
      PEND.delete(id);
      dropWorker();
      reject(new Error(`解包超时（${Math.round(timeout / 1000)} s）。包可能过大或算法极慢，可先用「全格式清单」看条目规模。`));
    }, timeout);
    PEND.set(id, {
      resolve: (d) => { if (fresh) dropWorker(); resolve(d); },
      reject: (e) => { if (fresh) dropWorker(); reject(e); },
      timer,
    });
    try {
      w.postMessage({ id, name, bytes, argv, argvList, stopOnSuccess, collect });
    } catch (e) {
      clearTimeout(timer);
      PEND.delete(id);
      reject(e);
    }
  });
}

/* ================= 输出解析 ================= */

const BLOCK_SEP = /\r?\n\r?\n/;

/* 7-Zip 的刷屏进度（\b 退格 + "  0M Scan" 行）会污染输出与 slt 解析，先洗掉 */
function cleanLog(text) {
  return String(text || "")
    .replace(/\u0008+/g, "")
    .replace(/^\s*\d+M\s+Scan\b.*$/gm, "")
    .replace(/^\s*\d+%\s+\d+.*$/gm, "");
}

function parseSlt(text) {
  const blocks = String(text || "").split(BLOCK_SEP);
  const header = {};
  const items = [];
  let first = true;
  for (const b of blocks) {
    const kv = {};
    for (const line of b.split(/\r?\n/)) {
      const i = line.indexOf(" = ");
      if (i <= 0) continue;
      kv[line.slice(0, i).trim()] = line.slice(i + 3);
    }
    if (!kv.Path && !kv.Type) continue;
    if (first && (kv.Type || kv["Physical Size"] || !kv.Size)) { Object.assign(header, kv); first = false; continue; }
    first = false;
    items.push({
      path: kv.Path || "",
      size: Number(kv.Size || 0),
      packed: Number(kv["Packed Size"] || 0),
      crc: kv.CRC || "",
      method: kv.Method || "",
      encrypted: kv.Encrypted === "+",
      solid: kv.Solid === "+" || kv.Block !== undefined,
      isDir: /D/.test(kv.Attributes || "") || /\/$/.test(kv.Path || ""),
      modified: kv.Modified || "",
      attr: kv.Attributes || "",
    });
  }
  return { header, items };
}

const RAR5 = /526172211a07/i, RAR4 = /526172211a0700/i;
const SEVENZ = /377abcaf271c/i, ZIP = /504b0304|504b0506|504b0708/i;

function snifKind(headHex) {
  if (RAR5.test(headHex) || RAR4.test(headHex)) return "RAR";
  if (SEVENZ.test(headHex)) return "7z";
  if (ZIP.test(headHex)) return "ZIP";
  return "其它（交给 7-Zip 自动识别）";
}

function hexHead(bytes, n = 8) {
  let s = "";
  for (let i = 0; i < Math.min(n, bytes.length); i++) s += bytes[i].toString(16).padStart(2, "0");
  return s;
}

const WRONG_PWD = /wrong password|password is incorrect|密码错误|口令错误|Cannot open encrypted archive|Can not open encrypted|Data Error in encrypted|CRC Failed|Headers Error|Cannot open file as archive|不可预料的归档/i;

function explainCode(code, log) {
  const t = String(log || "");
  if (code === 0) return "成功";
  if (/Cannot open encrypted archive/i.test(t)) return "归档头部已加密，必须先给口令（不知道就跑口令爆破）";
  if (/wrong password|密码错误|口令错误/i.test(t)) return "口令错误";
  if (/CRC Failed|Data Error|数据错误/i.test(t)) return "数据校验失败（口令错或包损坏）";
  if (/Can not open file as archive|不可预料的归档|Is not archive/i.test(t)) return "不是可识别的归档，或文件头被破坏";
  if (/Headers Error/i.test(t)) return "归档头部错误（截断 / 伪加密 / 拼接）";
  if (code === 1) return "有警告（部分条目失败，其余已解出）";
  if (code === 2) return "致命错误（口令错 / 数据损坏 / 不支持的加密）";
  if (code === 7) return "内存不足（页面 wasm 内存上限）";
  if (code === 8) return "参数错误";
  return `退出码 ${code}`;
}

/* ================= store-only ZIP 打包（导出解出的多文件） ================= */

function dosTime(d) {
  const time = ((d.getHours() & 31) << 11) | ((d.getMinutes() & 63) << 5) | ((d.getSeconds() / 2) & 31);
  const date = (((d.getFullYear() - 1980) & 127) << 9) | (((d.getMonth() + 1) & 15) << 5) | (d.getDate() & 31);
  return { time, date };
}

function buildZipStore(files) {
  const enc = new TextEncoder();
  const { time, date } = dosTime(new Date());
  const chunks = [];
  const central = [];
  let off = 0;
  for (const f of files) {
    const nameB = enc.encode(String(f.path || "file.bin").replace(/\\/g, "/"));
    const data = f.buf || new Uint8Array(0);
    const crc = crc32(data);
    const lh = new Uint8Array(30 + nameB.length);
    const dv = new DataView(lh.buffer);
    dv.setUint32(0, 0x04034b50, true);
    dv.setUint16(4, 20, true);
    dv.setUint16(6, 0x0800, true);
    dv.setUint16(8, 0, true);            // store
    dv.setUint16(10, time, true);
    dv.setUint16(12, date, true);
    dv.setUint32(14, crc, true);
    dv.setUint32(18, data.length, true);
    dv.setUint32(22, data.length, true);
    dv.setUint16(26, nameB.length, true);
    dv.setUint16(28, 0, true);
    lh.set(nameB, 30);
    chunks.push(lh, data);

    const ch = new Uint8Array(46 + nameB.length);
    const cv = new DataView(ch.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, 0, true);
    cv.setUint16(12, time, true);
    cv.setUint16(14, date, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, data.length, true);
    cv.setUint32(24, data.length, true);
    cv.setUint16(28, nameB.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    cv.setUint32(38, 0, true);
    cv.setUint32(42, off, true);
    ch.set(nameB, 46);
    central.push(ch);
    off += lh.length + data.length;
  }
  const cSize = central.reduce((s, c) => s + c.length, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, files.length, true);
  ev.setUint16(10, files.length, true);
  ev.setUint32(12, cSize, true);
  ev.setUint32(16, off, true);
  const all = [...chunks, ...central, eocd];
  const total = all.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let p = 0;
  for (const a of all) { out.set(a, p); p += a.length; }
  return out;
}

/* ================= 掩码口令生成 ================= */

const MASK_SETS = {
  d: "0123456789",
  l: "abcdefghijklmnopqrstuvwxyz",
  u: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  a: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
  s: "!@#$%^&*()_+-=[]{};:'\",.<>/?\\|`~",
  h: "0123456789abcdef",
  H: "0123456789ABCDEF",
};

function expandMask(mask, limit) {
  const slots = [];
  for (let i = 0; i < mask.length; i++) {
    const c = mask[i];
    if (c === "?" && i + 1 < mask.length) {
      const k = mask[++i];
      if (k === "?") slots.push(["?"]);
      else if (MASK_SETS[k]) slots.push(MASK_SETS[k].split(""));
      else slots.push([k]);
    } else slots.push([c]);
  }
  const out = [];
  const cur = [];
  const walk = (i) => {
    if (out.length >= limit) return;
    if (i === slots.length) { out.push(cur.join("")); return; }
    for (const ch of slots[i]) {
      cur.push(ch);
      walk(i + 1);
      cur.pop();
      if (out.length >= limit) return;
    }
  };
  walk(0);
  return out;
}

/* ================= 操作 ================= */

const TEXTY = /\.(txt|md|log|json|xml|csv|ini|conf|cfg|yml|yaml|html?|php|jsp|asp|aspx|js|ts|py|sh|bat|ps1|java|c|h|cpp|go|rs|sql|pem|key|crt|flag)$/i;
const IMG = /\.(png|jpe?g|gif|bmp|webp)$/i;

register({
  id: "a7z-list",
  cat: "archive",
  name: "全格式清单（内置 7-Zip）",
  desc: "浏览器内用 7-Zip 引擎列出 RAR/7z/ZIP/GZIP/BZ2/XZ/ZSTD/TAR/CAB/ISO 等任意归档：条目、方法、CRC、加密标记、固实块，不需要本机装 7-Zip。",
  kind: "file",
  tags: ["rar", "7z", "zip", "清单", "内置", "wasm"],
  params: [
    { key: "pwd", label: "口令（头部加密的包才需要）", type: "text", default: "" },
    { key: "limit", label: "最多显示条目", type: "number", default: 500 },
  ],
  runFile: async (bytes, p, ctx) => {
    const name = (ctx && ctx.name) || "input.bin";
    const r = await call7z({ bytes, name, argv: ["l", "-slt", "-p" + String(p.pwd || ""), "%IN%"] });
    const hit = r.hits && r.hits[0];
    if (!hit) return { text: "无输出（worker 未返回结果）" };
    const log = cleanLog(hit.log);
    if (hit.code !== 0) {
      const why = explainCode(hit.code, log);
      const tips = /头部已加密|口令/.test(why)
        ? ["头部加密的包连条目名都读不出来，必须先有口令。",
           "不知道口令 → 直接跑「压缩包口令爆破（内置 7-Zip）」，命中后自动解出内容。"]
        : [];
      return {
        text: [`归档：${name}（${snifKind(hexHead(bytes))}，${fmtSize(bytes.length)}）`,
          `读取失败：${why}（退出码 ${hit.code}）`, "", "原始输出（尾部）：", log.slice(-1000),
          ...(tips.length ? ["", "下一步：", ...tips.map((t) => "· " + t)] : [])].join("\n"),
      };
    }
    const { header, items } = parseSlt(log);
    const kind = header.Type || snifKind(hexHead(bytes));
    const lim = Math.max(1, Number(p.limit) || 500);
    const files = items.filter((x) => !x.isDir);
    const dirs = items.length - files.length;
    const enc = items.filter((x) => x.encrypted).length;
    const lines = [
      `归档：${name}　类型 ${kind}　大小 ${fmtSize(bytes.length)}`,
      `头部自述：物理 ${header["Physical Size"] || bytes.length} B　头部 ${header["Headers Size"] || "—"} B　方法 ${header.Method || "—"}　固实 ${header.Solid || "—"}${header.Volumes ? "　分卷 " + header.Volumes : ""}`,
      `条目 ${items.length}（文件 ${files.length} / 目录 ${dirs}），加密 ${enc} 个`,
      "",
    ];
    const show = items.slice(0, lim);
    for (const it of show) {
      const tag = it.isDir ? "D" : "F";
      const nm = it.path.length > 56 ? "…" + it.path.slice(-55) : it.path;
      const flags = [
        it.encrypted ? "🔒加密" : "",
        it.method ? it.method : "",
        it.crc ? "CRC " + it.crc : "",
        it.size ? fmtSize(it.size) : "",
      ].filter(Boolean).join("　");
      lines.push(`  [${tag}] ${nm.padEnd(50)} ${flags}`);
    }
    if (items.length > show.length) lines.push(`  … 另有 ${items.length - show.length} 条未显示（调大「最多显示条目」）`);
    const encrypted = files.filter((x) => x.encrypted);
    if (encrypted.length) {
      lines.push("", `加密条目 ${encrypted.length} 个：用「全格式解包（内置 7-Zip）」填口令，或直接跑「压缩包口令爆破」。`);
    }
    if (/RAR/i.test(kind)) lines.push("", "RAR 由内置 unRAR 代码解压（只读），分卷包请把 .part1.rar 这类首卷单独投入。");
    return { text: lines.join("\n") };
  },
});

register({
  id: "a7z-extract",
  cat: "archive",
  name: "全格式解包（内置 7-Zip）",
  desc: "浏览器内真解包：RAR/RAR5、7z、固实包、ZIP（含 AES-256/ZipCrypto）、GZIP、BZIP2、XZ、ZSTD、TAR、CAB、ISO、WIM 等，支持口令与条目过滤，解出内容直接预览和下载。",
  kind: "file",
  tags: ["rar", "7z", "解压", "解包", "aes", "固实", "内置", "wasm"],
  params: [
    { key: "pwd", label: "口令（空 = 无口令）", type: "text", default: "" },
    { key: "only", label: "只解匹配（通配，空 = 全部）", type: "text", default: "" },
    { key: "preview", label: "文本预览字节", type: "number", default: 1200 },
    { key: "keep", label: "最多导出文件数", type: "number", default: 25 },
  ],
  runFile: async (bytes, p, ctx) => {
    const name = (ctx && ctx.name) || "input.bin";
    const pwd = String(p.pwd || "");
    const argv = ["x", "%IN%", "-o%OUT%", "-y", "-bb1", "-p" + pwd];
    if (p.only) argv.push("-i!" + String(p.only));
    const r = await call7z({ bytes, name, argv, timeout: 300000 });
    const hit = r.hits && r.hits[0];
    if (!hit) return { text: "无输出（worker 未返回结果）" };
    const kind = snifKind(hexHead(bytes));
    const head = [`归档：${name}（${kind}，${fmtSize(bytes.length)}）${pwd ? `　口令 "${pwd}"` : "　无口令"}`];
    if (hit.code !== 0 && !(hit.out || []).length) {
      const why = explainCode(hit.code, hit.log);
      const tips = [];
      if (WRONG_PWD.test(hit.log)) {
        tips.push("口令不对。若不是人给的提示，直接跑「压缩包口令爆破（内置 7-Zip）」。");
        if (/ZIP/i.test(kind)) tips.push("ZIP 若是「伪加密」（本地头加密位被改），先跑「ZIP 结构 / 伪加密修复」，不必爆破。");
      }
      if (/Headers Error/i.test(hit.log)) tips.push("头部错误常见于字节被截断或包尾被裁：先跑「内嵌文件雕刻（binwalk）」找完整归档起点。");
      return { text: [head, "", `${why}`, "", "7-Zip 原始输出（尾部）：", cleanLog(hit.log).slice(-1600), ...(tips.length ? ["", "下一步：", ...tips.map((t) => "· " + t)] : [])].join("\n") };
    }
    const out = hit.out || [];
    const keep = Math.max(1, Number(p.keep) || 25);
    const prevN = Math.max(0, Number(p.preview) || 1200);
    const files = out.filter((o) => o.buf);
    const lines = [...head, "", `解出 ${out.length} 个条目${hit.truncated ? "（输出总量超限，部分内容被截断）" : ""}${hit.code === 1 ? "（有警告，部分条目失败）" : ""}`, ""];
    const attachments = [];
    let shown = 0;
    for (const o of out) {
      if (!o.buf) { lines.push(`  ⚠ ${o.path}  ${fmtSize(o.size)}（超过 64 MB，未读入页面，用「本机 7-Zip 解包」导出）`); continue; }
      const isImg = IMG.test(o.path);
      const isText = TEXTY.test(o.path) || printableRatio(o.buf.subarray(0, 2048)) > 0.85;
      const crcOk = o.buf.length === o.size;
      lines.push(`  ✔ ${o.path}  ${fmtSize(o.size)}${crcOk ? "" : "（截断）"}`);
      if (prevN > 0 && isText && shown < 6) {
        const prev = bytePreview(o.buf, prevN);
        lines.push("      " + prev.replace(/\n/g, "\n      ").slice(0, prevN + 400));
        shown++;
      }
      if (attachments.length < keep) {
        attachments.push({
          name: o.path.split("/").pop() || "file.bin",
          mime: isImg ? `image/${o.path.split(".").pop().toLowerCase().replace("jpg", "jpeg")}` : isText ? "text/plain;charset=utf-8" : "application/octet-stream",
          bytes: o.buf,
        });
      }
    }
    if (files.length > keep) {
      const zip = buildZipStore(files.map((f) => ({ path: f.path, buf: f.buf })));
      attachments.push({ name: name.replace(/\.[^.]+$/, "") + "-解出内容.zip", mime: "application/zip", bytes: zip });
      lines.push("", `（${files.length} 个文件超过导出上限 ${keep}，已另附一个 ZIP 打包全部）`);
    }
    if (hit.code === 1) lines.push("", "警告明细：", cleanLog(hit.log).slice(-800));
    if (files.length && files.every((f) => f.size === 0)) {
      lines.push("", "⚠ 所有条目都是 0 字节：典型是「口令为空/不对」时 7-Zip 仍返回成功但没解出内容。",
        "口令已知就填上重跑；不知道就跑「压缩包口令爆破（内置 7-Zip）」。");
    }
    return { text: lines.join("\n"), files: attachments };
  },
});

register({
  id: "a7z-brute",
  cat: "archive",
  name: "压缩包口令爆破（内置 7-Zip）",
  desc: "对 RAR/7z/ZIP(AES/ZipCrypto) 用内置 7-Zip 引擎逐口令验证：字典或掩码生成，命中即解出内容；纯浏览器运行，不联网、不装工具。",
  kind: "file",
  tags: ["爆破", "字典", "掩码", "rar", "7z", "zip", "口令"],
  params: [
    { key: "dict", label: "字典（每行一个，也可逗号分隔）", type: "textarea", default: "" },
    { key: "mask", label: "掩码（?d 数字 ?l 小写 ?u 大写 ?a 字母数字 ?s 符号，如 ?d?d?d?d）", type: "text", default: "" },
    { key: "max", label: "最多尝试次数", type: "number", default: 2000 },
    { key: "limit", label: "命中后最多导出文件数", type: "number", default: 25 },
  ],
  runFile: async (bytes, p, ctx) => {
    const name = (ctx && ctx.name) || "input.bin";
    const kind = snifKind(hexHead(bytes));
    const max = Math.max(1, Math.min(200000, Number(p.max) || 2000));
    const seen = new Set();
    const cands = [];
    for (const w of String(p.dict || "").split(/[\n,，;；\t]+/)) {
      const v = w.trim();
      if (!v || seen.has(v)) continue;
      seen.add(v); cands.push(v);
      if (cands.length >= max) break;
    }
    if (p.mask && cands.length < max) {
      for (const v of expandMask(String(p.mask).trim(), max - cands.length)) {
        if (seen.has(v)) continue;
        seen.add(v); cands.push(v);
      }
    }
    if (!cands.length) {
      return { text: "没有候选口令。填「字典」或「掩码」后再跑。\n例：字典填 flag、admin、123456；掩码填 ?d?d?d?d 试 0000-9999。" };
    }
    // 7zz WASM 单实例连续 callMain 约 450 次后堆损坏（memory access out of bounds），
    // 表现为后面的正确口令也测不出来。所以按批（300 个）换新 worker 跑，批次间只传候选 argv。
    const BATCH = 300;
    const t0 = performance.now();
    let hit = null, tried = 0, lastCode = 2, lastLog = "";
    for (let off = 0; off < cands.length && !hit; off += BATCH) {
      const chunk = cands.slice(off, off + BATCH);
      const argvList = chunk.map((c) => ["t", "%IN%", "-p" + c, "-bso0", "-bsp0"]);
      const r = await call7z({
        bytes, name, argvList, stopOnSuccess: true, collect: false, fresh: true,
        timeout: Math.min(120000, 15000 + chunk.length * 200),
      });
      tried += r.tried || 0;
      lastCode = r.code; lastLog = r.log || "";
      const h = (r.hits || []).find((x) => x.code === 0);
      if (h) hit = { i: off + h.i, pwd: chunk[h.i] };
    }
    const ms = Math.max(1, Math.round(performance.now() - t0));
    const head = [`归档：${name}（${kind}，${fmtSize(bytes.length)}）`, `候选 ${cands.length} 个，已试 ${tried} 个，用时 ${ms} ms（约 ${Math.round(tried / (ms / 1000))} 次/秒）`];
    if (!hit) {
      return {
        text: [...head, "", `未命中（最后状态：${explainCode(lastCode, lastLog)}）`, "",
          "下一步：",
          "· 换更大字典（rockyou 前 10 万常用口令；本工具单次上限 20 万）",
          "· 口令常是题目线索：文件名、作者、比赛名、flag 前缀、日期",
          "· ZIP 伪加密不必爆破 → 先跑「ZIP 结构 / 伪加密修复」",
          "· 已知明文片段时 bkcrack 比爆破快几个数量级（本机命令行）"].join("\n"),
      };
    }
    const pwd = hit.pwd;
    const ex = await call7z({ bytes, name, argv: ["x", "%IN%", "-o%OUT%", "-y", "-p" + pwd], timeout: 300000, fresh: true });
    const o = ex.hits && ex.hits[0];
    const out = (o && o.out) || [];
    const keep = Math.max(1, Number(p.keep) || 25);
    const lines = [...head, "", `✔ 命中口令：${pwd}`, `解出 ${out.length} 个条目：`, ""];
    const attachments = [];
    for (const f of out) {
      if (!f.buf) continue;
      lines.push(`  ${f.path}  ${fmtSize(f.size)}`);
      if (attachments.length < keep) {
        attachments.push({
          name: f.path.split("/").pop() || "file.bin",
          mime: IMG.test(f.path) ? "image/" + f.path.split(".").pop().toLowerCase().replace("jpg", "jpeg") : "application/octet-stream",
          bytes: f.buf,
        });
      }
      if (TEXTY.test(f.path) && f.buf.length < 4000) {
        lines.push("      " + bytePreview(f.buf, 600).replace(/\n/g, "\n      "));
      }
    }
    return { text: lines.join("\n"), files: attachments };
  },
});

register({
  id: "a7z-verify",
  cat: "archive",
  name: "口令 / 完整性校验（内置 7-Zip）",
  desc: "用 7-Zip 的 test 命令验证归档是否完整、口令是否正确，不解压落盘；适合先确认口令再正式解包，或判断下载包是否损坏。",
  kind: "file",
  tags: ["校验", "test", "口令", "crc"],
  params: [
    { key: "pwd", label: "口令（空 = 无口令）", type: "text", default: "" },
  ],
  runFile: async (bytes, p, ctx) => {
    const name = (ctx && ctx.name) || "input.bin";
    const pwd = String(p.pwd || "");
    const r = await call7z({ bytes, name, argv: ["t", "%IN%", "-p" + pwd], collect: false });
    const hit = r.hits && r.hits[0];
    const ok = hit && hit.code === 0;
    const lines = [
      `归档：${name}（${snifKind(hexHead(bytes))}，${fmtSize(bytes.length)}）`,
      `口令：${pwd ? `"${pwd}"` : "（无）"}`,
      `结果：${ok ? "✔ 完整，口令正确" : "✘ " + explainCode(hit ? hit.code : -1, hit ? hit.log : "")}`,
      `耗时：${r.ms} ms`,
    ];
    const noise = /^(7-Zip|Scanning|Testing|Everything is Ok|Files:|Size:|Compressed:|Folders:|Solid|Blocks|Path =|Type =|Physical|Headers)/m;
    const body = cleanLog(hit && hit.log ? hit.log : "").split(/\r?\n/).filter((l) => l.trim() && !noise.test(l)).slice(-12);
    if (body.length) lines.push("", "明细（尾部）：", ...body.map((l) => "  " + l));
    if (!ok && /wrong password|密码错误/i.test(hit ? hit.log : "")) lines.push("", "口令不对；要试多个口令用「压缩包口令爆破（内置 7-Zip）」。");
    return { text: lines.join("\n") };
  },
});
