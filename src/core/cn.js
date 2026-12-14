/*
 * cn.js — 中文本土编码：区位码（GB2312）、Unicode 码点、汉字编码互转。
 */
import { strBytes, bytesStr, hexOf } from "./util.js";
import { register } from "./registry.js";

/* GB2312 区位码：区 1..94、位 1..94，字节 = 0xA0 + 区/位 */
let gbkDecodeMap = null;
function buildGbkMap() {
  if (gbkDecodeMap) return gbkDecodeMap;
  const td = new TextDecoder("gbk");
  const map = new Map(); // 汉字 -> [区, 位]
  const bytes = new Uint8Array(2);
  for (let a = 1; a <= 94; a++) {
    for (let p = 1; p <= 94; p++) {
      bytes[0] = a + 0xa0; bytes[1] = p + 0xa0;
      const ch = td.decode(bytes);
      if (ch && ch.length === 1 && ch !== "\ufffd") map.set(ch, [a, p]);
    }
  }
  gbkDecodeMap = map;
  return map;
}

register({
  id: "quwei",
  cat: "cn",
  name: "区位码（GB2312）",
  desc: "汉字 ↔ 四位区位码（区号位号各两位）。解码支持连续数字与逗号分隔。",
  params: [{ key: "sep", label: "编码分隔", type: "text", default: "" }],
  encode(t, p) {
    const map = buildGbkMap();
    const out = [...t].map((ch) => {
      if (/[\x20-\x7e]/.test(ch)) return ch; // ASCII 原样
      const v = map.get(ch);
      return v ? String(v[0]).padStart(2, "0") + String(v[1]).padStart(2, "0") : "";
    });
    return out.join(p.sep);
  },
  decode(t) {
    const nums = t.replace(/[^0-9]/g, "");
    const td = new TextDecoder("gbk");
    let out = "";
    for (let i = 0; i + 3 < nums.length; i += 4) {
      const a = +nums.substr(i, 2), p = +nums.substr(i + 2, 2);
      if (a < 1 || a > 94 || p < 1 || p > 94) { out += "?"; continue; }
      out += td.decode(Uint8Array.from([a + 0xa0, p + 0xa0]));
    }
    return out;
  },
  detect(t) {
    const s = t.replace(/[\s,]/g, "");
    if (!/^[0-9]+$/.test(s) || s.length % 4) return 0;
    const groups = s.match(/\d{4}/g) || [];
    return groups.length >= 2 && groups.every((g) => { const a = +g.substr(0, 2), b = +g.substr(2); return a >= 1 && a <= 94 && b >= 1 && b <= 94; }) ? 0.5 : 0;
  },
});

register({
  id: "unicode-codepoint",
  cat: "cn",
  name: "汉字 ↔ Unicode 码点",
  desc: "逐字符输出 U+XXXX（支持十进制、\\u、&#x; 形式），或把一串码点还原成文字。",
  params: [{ key: "style", label: "输出格式", type: "select", default: "u", options: [
    { value: "u", label: "U+XXXX" }, { value: "u4", label: "\\uXXXX" },
    { value: "dec", label: "十进制" }, { value: "hex", label: "裸十六进制" },
  ] }],
  encode(t, p) {
    return [...t].map((ch) => {
      const c = ch.codePointAt(0);
      if (p.style === "dec") return c;
      if (p.style === "hex") return c.toString(16);
      const h = c.toString(16).toUpperCase().padStart(4, "0");
      return p.style === "u4" ? "\\u" + h : "U+" + h;
    }).join(" ");
  },
  decode(t) {
    return t.split(/[\s,]+/).filter(Boolean).map((tk) => {
      const s = tk.replace(/^U\+|^\\u|^0x/i, "");
      const n = /^[0-9]+$/.test(s) ? parseInt(s, 10) : parseInt(s, 16);
      return Number.isFinite(n) ? String.fromCodePoint(n) : "";
    }).join("");
  },
  detect(t) {
    return /(U\+[0-9A-F]{4,6}|\\u[0-9A-F]{4})/i.test(t) && /\s/.test(t.trim()) ? 0.55 : 0;
  },
});

register({
  id: "gbk-hex",
  cat: "cn",
  name: "汉字 ↔ GBK 十六进制",
  desc: "把中文按 GBK/GB18030 编码成十六进制（或反向），处理老题里的 GBK 乱码。",
  params: [{ key: "enc", label: "编码", type: "select", default: "gbk", options: [
    { value: "gbk", label: "GBK" }, { value: "gb18030", label: "GB18030" }, { value: "big5", label: "Big5" },
  ] }],
  encode(t, p) {
    // 浏览器 TextEncoder 只支持 UTF-8，这里用 GBK 反查表编码
    const map = buildGbkMap();
    const out = [];
    for (const ch of t) {
      if (/[\x00-\x7f]/.test(ch)) { out.push(hexOf(strBytes(ch))); continue; }
      const v = map.get(ch);
      out.push(v ? hexOf(Uint8Array.from([v[0] + 0xa0, v[1] + 0xa0])) : "3f");
    }
    return out.join(" ");
  },
  decode(t, p) {
    const b = Uint8Array.from(t.replace(/[^0-9a-fA-F]/g, "").match(/.{1,2}/g).map((h) => parseInt(h, 16)));
    try { return new TextDecoder(p.enc).decode(b); } catch { return bytesStr(b); }
  },
});

register({
  id: "cn-morse-code",
  cat: "cn",
  name: "中文电码（电报码）速查",
  desc: "四位一组的中文电码需按码表查字。给出识别判据与常用字对照，避免盲目猜。",
  kind: "guide",
  run(t) {
    const s = t.replace(/[^0-9]/g, "");
    return [
      "中文电码（Chinese Telegraph Code，CCC）判据与处理：",
      `· 输入数字位数 ${s.length}，是否 4 的倍数：${s.length % 4 === 0 ? "是" : "否（可能含分隔符或参杂其他码）"}`,
      "· 四位一组、范围大致 0001–9999，且大量集中在 2000–7000 → 中文电码。",
      "",
      "常用字码（便于快速验证方向）：",
      "  的 2901   一 0001   是 2508   在 0961   不 0130   了 0054",
      "  我 2053   有 2589   人 0086   中 0022   国 0948   你 0132",
      "",
      "处理方式：",
      "1) 在线码表/离线字典逐组查（本工具不内置 1 万字码表，避免版本差异）；",
      "2) 若查出的字构成通顺句子 → 方向正确，再找 flag 段；",
      "3) 若查不出 → 可能不是电码，而是「四位一组十六进制」「区位码」，用「区位码」操作试。",
    ].join("\n");
  },
});
