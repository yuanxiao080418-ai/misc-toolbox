/*
 * serialize.js — 序列化 / 数据：NBT（含 Minecraft region 存档）、Protobuf 裸解析、JSON 整理。
 */
import {
  strBytes, bytesStr, hexOf, fmtSize, inflateZlib, inflateRaw, gzipInflate, concatBytes, looksLikeText,
} from "./util.js";
import { register } from "./registry.js";

/* ================= NBT ================= */
class NbtReader {
  constructor(bytes) {
    this.b = bytes;
    this.dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.p = 0;
  }
  u8() { return this.b[this.p++]; }
  i16() { const v = this.dv.getInt16(this.p); this.p += 2; return v; }
  u16() { const v = this.dv.getUint16(this.p); this.p += 2; return v; }
  i32() { const v = this.dv.getInt32(this.p); this.p += 4; return v; }
  i64() { const v = this.dv.getBigInt64(this.p); this.p += 8; return v; }
  f32() { const v = this.dv.getFloat32(this.p); this.p += 4; return v; }
  f64() { const v = this.dv.getFloat64(this.p); this.p += 8; return v; }
  str() { const n = this.u16(); const s = bytesStr(this.b.subarray(this.p, this.p + n)); this.p += n; return s; }
  payload(type) {
    switch (type) {
      case 1: { const v = this.u8(); return v > 127 ? v - 256 : v; }
      case 2: return this.i16();
      case 3: return this.i32();
      case 4: return this.i64().toString();
      case 5: return this.f32();
      case 6: return this.f64();
      case 7: { const n = this.i32(); const arr = this.b.subarray(this.p, this.p + n); this.p += n; return `[B;${n}] ${hexOf(arr.subarray(0, 32))}`; }
      case 8: return this.str();
      case 9: {
        const et = this.u8(), n = this.i32();
        const arr = [];
        for (let i = 0; i < n; i++) arr.push(this.payload(et));
        return { __list: et, items: arr };
      }
      case 10: {
        const obj = {};
        for (;;) {
          const t = this.u8();
          if (t === 0) break;
          const name = this.str();
          obj[name] = this.payload(t);
        }
        return obj;
      }
      case 11: { const n = this.i32(); const arr = []; for (let i = 0; i < n; i++) arr.push(this.i32()); return { __intArray: arr }; }
      case 12: { const n = this.i32(); const arr = []; for (let i = 0; i < n; i++) arr.push(this.i64().toString()); return { __longArray: arr }; }
      default: throw new Error("未知 TAG 类型 " + type);
    }
  }
}

export function parseNbt(bytes) {
  const r = new NbtReader(bytes);
  const type = r.u8();
  if (type !== 10) throw new Error("根 TAG 不是 Compound（实际 " + type + "）");
  const name = r.str();
  const value = r.payload(10);
  return { name, value, consumed: r.p };
}

function nbtToText(v, indent = 0, out = [], key = null) {
  const pad = "  ".repeat(indent);
  const label = key !== null ? `${key}: ` : "";
  if (v === null || typeof v !== "object") {
    out.push(pad + label + JSON.stringify(v));
    return out;
  }
  if (Array.isArray(v) || v.__list || v.__intArray || v.__longArray) {
    const arr = v.items || (Array.isArray(v) ? v : v.__intArray || v.__longArray);
    if (!arr) { out.push(pad + label + "..."); return out; }
    if (arr.length && typeof arr[0] !== "object" && arr.length < 24) {
      out.push(pad + label + "[" + arr.join(", ") + "]");
    } else {
      out.push(pad + label + `[${arr.length} 项]`);
      arr.slice(0, 400).forEach((x, i) => nbtToText(x, indent + 1, out, i));
    }
    return out;
  }
  out.push(pad + label + "{");
  for (const k of Object.keys(v)) nbtToText(v[k], indent + 1, out, k);
  out.push(pad + "}");
  return out;
}

register({
  id: "nbt-parse",
  cat: "serialize",
  name: "NBT 解析",
  desc: "Minecraft NBT（含 gzip 压缩的 level.dat / 区块）→ 可读树。命令方块、告示牌、书内容都在里面。",
  tags: ["hot", "ctf"],
  kind: "file",
  params: [{ key: "depth", label: "最大缩进层级（0=全部）", type: "number", default: 0 }],
  runFile: async (bytes, p, ctx) => {
    let raw = bytes;
    if (raw[0] === 0x1f && raw[1] === 0x8b) raw = await gzipInflate(raw);
    else if (raw[0] === 0x78) { try { raw = await inflateZlib(raw); } catch {} }
    const { name, value } = parseNbt(raw);
    const lines = nbtToText(value);
    const joined = lines.join("\n");
    const max = Number(p.depth) || 0;
    const shown = max ? lines.filter((l) => (l.match(/^ */)[0].length / 2) < max).join("\n") : joined;
    return { text: `根 TAG「${name}」，输出 ${lines.length} 行（${ctx.name || ""}）\n\n` + shown.slice(0, 60000) };
  },
});

register({
  id: "mca-region",
  cat: "serialize",
  name: "Minecraft 存档区块扫描",
  desc: "解析 r.x.z.mca：定位 1024 个区块、逐块 zlib 解压、提 NBT 并检索 fla\\g/命令/告示牌文本（存档探宝必备）。",
  tags: ["ctf", "hot"],
  kind: "file",
  params: [
    { key: "kw", label: "关键字检索", type: "text", default: "flag|ctf|ISCTF|tellraw|sign|Command" },
    { key: "max", label: "最多解析区块", type: "number", default: 64 },
    { key: "full", label: "同时输出每块文本", type: "bool", default: false },
  ],
  runFile: async (bytes, p) => {
    if (bytes.length < 8192) throw new Error("文件不足 8 KiB，不是 region 文件");
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const hits = [];
    const chunks = [];
    for (let i = 0; i < 1024; i++) {
      const off3 = (bytes[i * 4] << 16) | (bytes[i * 4 + 1] << 8) | bytes[i * 4 + 2];
      const sectors = bytes[i * 4 + 3];
      if (!off3 || !sectors) continue;
      const start = off3 * 4096;
      if (start + 5 > bytes.length) continue;
      const len = dv.getUint32(start);
      const comp = bytes[start + 4];
      if (len < 1 || start + 5 + len > bytes.length) continue;
      const data = bytes.subarray(start + 5, start + 5 + len);
      let raw = null;
      try {
        raw = comp === 1 ? await gzipInflate(data) : comp === 2 ? await inflateZlib(data) : comp === 3 ? data : null;
      } catch { raw = null; }
      if (!raw) continue;
      const cx = i % 32, cz = Math.floor(i / 32);
      let nbtText = "";
      try { nbtText = nbtToText(parseNbt(raw).value).join("\n"); } catch { nbtText = bytesStr(raw); }
      const strings = nbtText.match(/"[^"]{4,}"/g) || [];
      const re = (() => { try { return new RegExp(p.kw, "i"); } catch { return null; } })();
      const matched = strings.filter((s) => re ? re.test(s) : true);
      chunks.push({ cx, cz, len: raw.length, comp, nbtText });
      if (matched.length) hits.push(`区块 (${cx},${cz}) 压缩=${comp} 解压=${fmtSize(raw.length)}\n  ` + matched.slice(0, 20).join("\n  "));
    }
    const max = Number(p.max) || 64;
    let full = "";
    if (p.full) full = "\n\n[全部区块文本]\n" + chunks.slice(0, max).map((c) => `— 区块 (${c.cx},${c.cz}) —\n${c.nbtText.slice(0, 3000)}`).join("\n\n");
    return {
      text: `有效区块 ${chunks.length} 个，命中 ${hits.length} 个\n\n` + (hits.length ? hits.join("\n\n") : "未命中关键字（改关键字或勾选「输出每块文本」）") + full,
    };
  },
});

/* ================= Protobuf ================= */
function readVarint(b, p) {
  let v = 0n, shift = 0n, i = p;
  while (i < b.length) {
    const x = b[i++];
    v |= BigInt(x & 0x7f) << shift;
    shift += 7n;
    if (!(x & 0x80)) break;
  }
  return { value: v, next: i };
}

function parseProto(bytes, depth = 0) {
  if (depth > 4) return [{ note: "达到深度上限" }];
  const fields = [];
  let p = 0;
  while (p < bytes.length) {
    let tag;
    try { tag = readVarint(bytes, p); } catch { break; }
    p = tag.next;
    const key = Number(tag.value);
    if (!key) break;
    const fieldNo = key >> 3, wire = key & 7;
    if (fieldNo === 0) break;
    if (wire === 0) { const v = readVarint(bytes, p); p = v.next; fields.push({ field: fieldNo, wire, value: v.value.toString() }); }
    else if (wire === 2) {
      const len = readVarint(bytes, p); p = len.next;
      const end = p + Number(len.value);
      if (end > bytes.length) break;
      const sub = bytes.subarray(p, end);
      p = end;
      let asText = bytesStr(sub);
      const printable = /^[\x09\x0a\x0d\x20-\x7e\u4e00-\u9fff]*$/.test(asText) && asText.length > 0;
      let nested = null;
      if (!printable && sub.length > 2) {
        try { const n = parseProto(sub, depth + 1); if (n.length && n.every((x) => x.field)) nested = n; } catch {}
      }
      fields.push({ field: fieldNo, wire, value: printable ? asText.slice(0, 300) : (nested || hexOf(sub.subarray(0, 64))) });
    } else if (wire === 5) { const v = new DataView(bytes.buffer, bytes.byteOffset + p, 4).getUint32(0, true); p += 4; fields.push({ field: fieldNo, wire, value: String(v) }); }
    else if (wire === 1) { const v = new DataView(bytes.buffer, bytes.byteOffset + p, 8).getFloat64(0, true); p += 8; fields.push({ field: fieldNo, wire, value: String(v) }); }
    else break;
  }
  return fields;
}

register({
  id: "protobuf-raw",
  cat: "serialize",
  name: "Protobuf 裸解析",
  desc: "无 .proto 也能按 wire-format 解出字段号/类型/值，嵌套结构递归展开（gRPC、游戏协议、自定义序列化）。",
  tags: ["ctf"],
  kind: "file",
  params: [{ key: "hex", label: "输入是十六进制文本", type: "bool", default: false }],
  runFile: async (bytes, p) => {
    let data = bytes;
    if (p.hex) data = Uint8Array.from(bytesStr(bytes).replace(/[^0-9a-fA-F]/g, "").match(/.{1,2}/g).map((h) => parseInt(h, 16)));
    const fields = parseProto(data);
    const fmt = (arr, ind = 0) => arr.map((f) => {
      const pad = "  ".repeat(ind);
      if (Array.isArray(f.value)) return `${pad}#${f.field} (len→嵌套)\n` + fmt(f.value, ind + 1);
      return `${pad}#${f.field} wire=${f.wire}  ${JSON.stringify(f.value).slice(0, 200)}`;
    }).join("\n");
    return { text: fields.length ? fmt(fields) : "解析不出字段（可能不是 protobuf，或需先 base64 解码）" };
  },
});

register({
  id: "json-tool",
  cat: "serialize",
  name: "JSON 美化 / 取字段",
  desc: "格式化、压缩、按路径取值（a.b[0].c），也把 \\uXXXX 转义展开成中文。",
  params: [
    { key: "mode", label: "模式", type: "select", default: "pretty", options: [
      { value: "pretty", label: "美化" }, { value: "min", label: "压缩" }, { value: "path", label: "按路径取值" },
    ] },
    { key: "path", label: "路径（如 data.list[0].name）", type: "text", default: "" },
  ],
  run(t, p) {
    let obj;
    try { obj = JSON.parse(t); } catch (e) { throw new Error("JSON 解析失败：" + e.message + "\n（若是 \\uXXXX 转义串，先切「美化」再试）"); }
    if (p.mode === "min") return JSON.stringify(obj);
    if (p.mode === "path" && p.path) {
      let cur = obj;
      for (const seg of p.path.replace(/\[(\d+)\]/g, ".$1").split(".").filter(Boolean)) {
        cur = cur === undefined || cur === null ? cur : cur[seg];
      }
      return typeof cur === "object" ? JSON.stringify(cur, null, 2) : String(cur);
    }
    return JSON.stringify(obj, null, 2);
  },
  detect(t) {
    const s = t.trim();
    if (!/^[[{]/.test(s)) return 0;
    try { JSON.parse(s); return 0.7; } catch { return 0; }
  },
});
