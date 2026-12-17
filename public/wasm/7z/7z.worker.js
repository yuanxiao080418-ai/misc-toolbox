/*
 * 7z.worker.js — 7-Zip (7zz) WASM 工作线程
 * 资源：public/wasm/7z/7zz.wasm + 7zz.es6.js（7-Zip 26.00，License.txt / unRarLicense.txt 随附）
 *
 * 主线程 → worker
 *   { id, name, bytes: ArrayBuffer, argv?: string[], argvList?: string[][],
 *     stopOnSuccess?: boolean, collect?: boolean }
 *   argv 占位：%IN% → /w/in/<name>，%OUT% → /w/out
 * worker → 主线程
 *   { id, code, ms, tried, log, hits: [{ i, code, log, out: [{path,size,buf}], truncated }], truncated }
 *   { id, error }
 *
 * 设计要点
 *   · 模块单例复用（初始化 ~10 ms）；每次作业前清空 /w，避免跨题污染。
 *   · ⚠ 但 7zz WASM 单实例连续 callMain 约 450 次后堆会损坏（memory access out of bounds，
 *     表现为后面的正确口令也测不出）。大批量爆破由主线程分批（每批 300 个候选、fresh=true）
 *     换新 worker 执行，本文件不需改动。
 *   · callMain 可重复调用（7zz 打包时 noInitialRun，main 返回后实例仍活），口令爆破因此在
 *     一个 worker 消息内循环完成 —— 包体只跨线程传一次，不是每个口令一次。
 *   · 输出总量超限即截断，避免 4 GB 包把页面拖死。
 */
import SevenZip from "./7zz.es6.js";

const DIR_IN = "/w/in";
const DIR_OUT = "/w/out";
const LIMIT_LOG = 4000;
const LIMIT_OUT_TOTAL = 256 * 1024 * 1024;
const LIMIT_OUT_FILE = 64 * 1024 * 1024;

let MOD = null;
let LOG = [];

async function ensure() {
  if (MOD) return MOD;
  const base = new URL(".", import.meta.url).href;
  const buf = await (await fetch(new URL("7zz.wasm", base).href)).arrayBuffer();
  LOG = [];
  MOD = await SevenZip({
    wasmBinary: buf,
    locateFile: (p) => new URL(p, base).href,
    print: (s) => { if (LOG.length < LIMIT_LOG) LOG.push(String(s)); },
    printErr: (s) => { if (LOG.length < LIMIT_LOG) LOG.push(String(s)); },
  });
  return MOD;
}

function rmrf(sz, p) {
  let st;
  try { st = sz.FS.stat(p); } catch { return; }
  if (sz.FS.isDir(st.mode)) {
    let list;
    try { list = sz.FS.readdir(p); } catch { list = []; }
    for (const f of list) if (f !== "." && f !== "..") rmrf(sz, p + "/" + f);
    try { sz.FS.rmdir(p); } catch { /* 非空 / 已删 */ }
  } else {
    try { sz.FS.unlink(p); } catch { /* 已删 */ }
  }
}

function mkdirp(sz, p) {
  let cur = "";
  for (const seg of p.split("/").filter(Boolean)) {
    cur += "/" + seg;
    try { sz.FS.mkdir(cur); } catch { /* 已存在 */ }
  }
}

function collect(sz, rel, acc, budget) {
  let list;
  try { list = sz.FS.readdir(rel ? DIR_OUT + "/" + rel : DIR_OUT); } catch { return; }
  for (const f of list) {
    if (f === "." || f === "..") continue;
    const shown = rel ? rel + "/" + f : f;
    const full = DIR_OUT + "/" + shown;
    let st;
    try { st = sz.FS.stat(full); } catch { continue; }
    if (sz.FS.isDir(st.mode)) { collect(sz, shown, acc, budget); continue; }
    if (budget.left <= 0) { acc.truncated = true; continue; }
    let buf;
    try { buf = sz.FS.readFile(full); } catch { continue; }
    if (buf.length > LIMIT_OUT_FILE) {
      acc.truncated = true;
      acc.items.push({ path: shown, size: buf.length, buf: null });
      continue;
    }
    const keep = Math.min(buf.length, budget.left);
    if (keep < buf.length) acc.truncated = true;
    acc.items.push({ path: shown, size: buf.length, buf: keep === buf.length ? buf : buf.slice(0, keep) });
    budget.left -= keep;
  }
}

function callOne(sz, argv, inPath) {
  LOG = [];
  const a = (argv || []).map((x) => String(x).replace(/%IN%/g, inPath).replace(/%OUT%/g, DIR_OUT));
  let code = 0;
  try { code = sz.callMain(a); }
  catch (e) {
    const m = /exit\((-?\d+)\)/i.exec(String((e && e.message) || e));
    if (m) code = Number(m[1]);
    else return { code: -1, log: String((e && e.message) || e) };
  }
  return { code, log: LOG.join("\n") };
}

self.onmessage = async (ev) => {
  const job = ev.data || {};
  const id = job.id;
  if (!id) return;
  const t0 = Date.now();
  try {
    const sz = await ensure();

    /* 清场并按作业写入输入文件 */
    rmrf(sz, "/w");
    mkdirp(sz, DIR_IN);
    mkdirp(sz, DIR_OUT);
    const name = String(job.name || "input.bin").replace(/^.*[\\/]/, "") || "input.bin";
    const inPath = DIR_IN + "/" + name;
    sz.FS.writeFile(inPath, new Uint8Array(job.bytes));

    const list = Array.isArray(job.argvList) && job.argvList.length ? job.argvList : [job.argv || []];
    const stopOnSuccess = !!job.stopOnSuccess;
    const hits = [];
    let lastCode = 0;
    let tried = 0;

    for (let i = 0; i < list.length; i++) {
      rmrf(sz, DIR_OUT);
      mkdirp(sz, DIR_OUT);
      const r = callOne(sz, list[i], inPath);
      tried++;
      lastCode = r.code;
      const ok = r.code === 0;
      if (stopOnSuccess && !ok) continue;

      let out = [];
      let truncated = false;
      if (job.collect !== false) {
        const acc = { items: [], truncated: false };
        collect(sz, "", acc, { left: LIMIT_OUT_TOTAL });
        out = acc.items;
        truncated = acc.truncated;
      }
      hits.push({ i, code: r.code, log: r.log, out, truncated });
      if (stopOnSuccess && ok) break;
      if (hits.length >= 40 && !stopOnSuccess) break; // 只回传前 40 次明细，其余仅计数
    }

    const transfer = [];
    for (const h of hits) for (const o of h.out) if (o.buf && o.buf.buffer) transfer.push(o.buf.buffer);
    self.postMessage(
      { id, code: lastCode, ms: Date.now() - t0, tried, log: LOG.join("\n"), hits },
      transfer,
    );
  } catch (e) {
    self.postMessage({ id, error: String((e && e.message) || e), ms: Date.now() - t0 });
  }
};

/* 预热：页面加载后先拉 wasm，首次点击不必等下载 */
self.postMessage({ id: 0, ready: false });
ensure().then(() => self.postMessage({ id: 0, ready: true })).catch(() => {});
