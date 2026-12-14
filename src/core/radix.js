/*
 * radix.js — 进制 / 字符集：任意进制大整数、文本↔进制、时间戳、IP、颜色码。
 */
import { strBytes, bytesStr, hexOf, encodeBaseBig, decodeBaseBig } from "./util.js";
import { register } from "./registry.js";

const DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz";

register({
  id: "radix-convert",
  cat: "radix",
  name: "任意进制转换",
  desc: "把一个整数从 A 进制转到 B 进制（2–36），大整数无损，支持 0x/0b 前缀自动识别。",
  tags: ["hot"],
  params: [
    { key: "from", label: "源进制（0=自动）", type: "number", default: 0 },
    { key: "to", label: "目标进制", type: "number", default: 10 },
  ],
  run(t, p) {
    let s = t.trim().replace(/[\s_]/g, "").toLowerCase();
    let from = Number(p.from) || 0;
    if (!from) {
      if (/^0x/.test(s)) { from = 16; s = s.slice(2); }
      else if (/^0b/.test(s)) { from = 2; s = s.slice(2); }
      else if (/^0o/.test(s)) { from = 8; s = s.slice(2); }
      else {
        const maxD = Math.max(...[...s].map((c) => DIGITS.indexOf(c)));
        from = /^[0-9]+$/.test(s) ? (maxD < 8 ? 10 : 10) : maxD + 1;
      }
    }
    const to = Math.max(2, Math.min(36, Number(p.to) || 10));
    const n = decodeBaseBig(s, DIGITS.slice(0, from));
    let v = 0n;
    for (const b of n) v = (v << 8n) | BigInt(b);
    if (to === 10) return v.toString();
    return v.toString(to);
  },
});

register({
  id: "text-to-radix",
  cat: "radix",
  name: "文本 ↔ 十进制 / 八进制",
  desc: "按字节输出十进制、八进制或十六进制（可带分隔），反向还原。",
  params: [
    { key: "base", label: "进制", type: "select", default: "10", options: [
      { value: "10", label: "十进制" }, { value: "8", label: "八进制" }, { value: "16", label: "十六进制" },
    ] },
    { key: "sep", label: "分隔", type: "text", default: " " },
  ],
  encode(t, p) {
    const b = strBytes(t), base = +p.base;
    return [...b].map((x) => x.toString(base)).join(p.sep);
  },
  decode(t, p) {
    const base = +p.base;
    return bytesStr(Uint8Array.from(t.split(/[^0-9a-fA-F]+/).filter(Boolean).map((x) => parseInt(x, base) & 255)));
  },
});

register({
  id: "timestamp",
  cat: "radix",
  name: "时间戳转换",
  desc: "Unix 秒/毫秒、Windows FILETIME、Salted（Chrome）多格式互看，附 UTC+8 时间。",
  params: [{ key: "unit", label: "秒 / 毫秒", type: "select", default: "auto", options: [
    { value: "auto", label: "自动" }, { value: "s", label: "秒" }, { value: "ms", label: "毫秒" },
  ] }],
  run(t, p) {
    const s = t.trim();
    if (!/^\d+$/.test(s)) throw new Error("请输入纯数字时间戳");
    let ms;
    if (p.unit === "s") ms = Number(s) * 1000;
    else if (p.unit === "ms") ms = Number(s);
    else ms = s.length >= 13 ? Number(s) : Number(s) * 1000;
    const d = new Date(ms);
    const p2 = (x) => String(x).padStart(2, "0");
    const local = `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
    let filetime = "—";
    try {
      const ft = BigInt(s) * 10000000n + 116444736000000000n;
      filetime = ft.toString() + "  (" + new Date(Number(s) * 1000).toISOString() + ")";
    } catch {}
    return [
      `原始输入      ${s}`,
      `判定单位      ${s.length >= 13 ? "毫秒（13 位以上）" : "秒"}`,
      `本地时间      ${local}  (${Intl.DateTimeFormat().resolvedOptions().timeZone})`,
      `UTC           ${d.toISOString()}`,
      `Unix 秒       ${Math.floor(ms / 1000)}`,
      `Unix 毫秒     ${ms}`,
      `Windows FILETIME  ${filetime}`,
      `Chrome 时间   ${(ms / 1000 + 11644473600).toFixed(0)}（1601-01-01 起，秒）`,
    ].join("\n");
  },
});

register({
  id: "ip-convert",
  cat: "radix",
  name: "IP ↔ 整数",
  desc: "IPv4 点分十进制与 32 位整数互转，支持 hex/二进制输出。",
  params: [{ key: "mode", label: "输出", type: "select", default: "dec", options: [
    { value: "dec", label: "十进制" }, { value: "hex", label: "十六进制" }, { value: "bin", label: "二进制" },
  ] }],
  run(t, p) {
    const s = t.trim();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
      const n = s.split(".").reduce((a, x) => (a << 8) + (+x), 0) >>> 0;
      return p.mode === "hex" ? "0x" + n.toString(16).padStart(8, "0") : p.mode === "bin" ? n.toString(2).padStart(32, "0") : String(n);
    }
    const n = /^0x/i.test(s) ? parseInt(s, 16) : parseInt(s, 10);
    if (!Number.isFinite(n)) throw new Error("无法识别为 IP 或整数");
    return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
  },
});

register({
  id: "color-convert",
  cat: "radix",
  name: "颜色码转换",
  desc: "HEX / RGB / HSL 互转，取色隐写题里常要按通道值还原字节。",
  run(t) {
    const s = t.trim();
    const hex = s.replace(/^#/, "");
    if (/^[0-9a-fA-F]{6}$/.test(hex)) {
      const r = parseInt(hex.substr(0, 2), 16), g = parseInt(hex.substr(2, 2), 16), b = parseInt(hex.substr(4, 2), 16);
      const mx = Math.max(r, g, b), mn = Math.min(r, g, b);
      const l = (mx + mn) / 2 / 255;
      let h = 0, sat = 0;
      if (mx !== mn) {
        const d = mx - mn;
        sat = l > 0.5 ? d / (2 - mx / 255 - mn / 255) : d / (mx / 255 + mn / 255);
        if (mx === r) h = ((g - b) / d + (g < b ? 6 : 0)) / 6;
        else if (mx === g) h = ((b - r) / d + 2) / 6;
        else h = ((r - g) / d + 4) / 6;
      }
      return [
        `HEX  #${hex.toUpperCase()}`,
        `RGB  rgb(${r}, ${g}, ${b})   字节 ${r} ${g} ${b}   hex ${r.toString(16).padStart(2, "0")} ${g.toString(16).padStart(2, "0")} ${b.toString(16).padStart(2, "0")}`,
        `HSL  hsl(${(h * 360).toFixed(0)}, ${(sat * 100).toFixed(0)}%, ${(l * 100).toFixed(0)}%)`,
        `十进制  ${(r << 16 | g << 8 | b)}`,
      ].join("\n");
    }
    const m = s.match(/(\d+)[,\s]+(\d+)[,\s]+(\d+)/);
    if (m) return "#" + [m[1], m[2], m[3]].map((x) => (+x).toString(16).padStart(2, "0")).join("");
    throw new Error("请输入 #RRGGBB 或 r,g,b");
  },
});
