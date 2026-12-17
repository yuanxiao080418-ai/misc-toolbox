/*
 * fancy.js — 花式 / CTF 编码：摩斯、培根、A1Z26、敲击码、云影/01248、元素周期表、
 *             键盘位移、手机九键、DNA、栅栏、Brainfuck 解释器、猪圈码速查。
 */
import { strBytes, bytesStr, hexOf } from "./util.js";
import { register } from "./registry.js";

/* ---------------- 摩斯 ---------------- */
const MORSE = {
  A: ".-", B: "-...", C: "-.-.", D: "-..", E: ".", F: "..-.", G: "--.", H: "....",
  I: "..", J: ".---", K: "-.-", L: ".-..", M: "--", N: "-.", O: "---", P: ".--.",
  Q: "--.-", R: ".-.", S: "...", T: "-", U: "..-", V: "...-", W: ".--", X: "-..-",
  Y: "-.--", Z: "--..",
  0: "-----", 1: ".----", 2: "..---", 3: "...--", 4: "....-",
  5: ".....", 6: "-....", 7: "--...", 8: "---..", 9: "----.",
  ".": ".-.-.-", ",": "--..--", "?": "..--..", "'": ".----.", "!": "-.-.--",
  "/": "-..-.", "(": "-.--.", ")": "-.--.-", "&": ".-...", ":": "---...",
  ";": "-.-.-.", "=": "-...-", "+": ".-.-.", "-": "-....-", "_": "..--.-",
  '"': ".-..-.", "$": "...-..-", "@": ".--.-.",
};
const MORSE_REV = Object.fromEntries(Object.entries(MORSE).map(([k, v]) => [v, k]));

/* 标准摩斯解码：空白分隔字符，/ 或 3+ 空白/换行 分隔单词 */
function morseStandardDecode(s) {
  const words = s.split(/\s*\/\s*|\s{3,}|\n+/);
  return words.map((w) => w.split(/\s+/).map((code) => {
    const c = code.trim();
    if (!c) return "";
    return MORSE_REV[c] || (c === "?" ? "" : "¿");
  }).join("")).join(" ").trim();
}

/*
 * 点划二进制：点=1、划=0，空白 / 斜杠 / 换行 分组，每组是一个 Unicode 码位
 * （按位写入、不补前导零，所以 ASCII 字母 7 位，汉字 15~16 位）。
 * 例：`..--..-` → 1100110 → f；`.---.--....---..` → 0x89E3 → 解。
 */
function morseBinaryDecode(s) {
  const groups = s.split(/[\s/]+/).filter(Boolean);
  if (!groups.length) return null;
  let out = "", hasLong = false;
  for (const g of groups) {
    if (!/^[.-]+$/.test(g) || g.length > 24) return null;
    const cp = parseInt(g.replace(/\./g, "1").replace(/-/g, "0"), 2);
    if (!Number.isFinite(cp) || cp < 0x20 || cp > 0x10ffff) return null;
    if ((cp >= 0x7f && cp <= 0x9f) || (cp >= 0xd800 && cp <= 0xdfff)) return null;
    out += String.fromCodePoint(cp);
    if (g.length >= 7) hasLong = true;
  }
  return hasLong ? out : null;
}

register({
  id: "morse",
  cat: "fancy",
  name: "摩斯电码",
  desc: "标准国际摩斯表（字母/数字/标点）。解码容忍任意分隔符与大小写；整串不是标准摩斯时会自动按「点划二进制」再解（点=1、划=0，空格分组、不补前导零，按 Unicode 码位还原，中文也能解）。",
  tags: ["hot", "ctf"],
  params: [
    { key: "dot", label: "点符号", type: "text", default: "." },
    { key: "dash", label: "划符号", type: "text", default: "-" },
    { key: "sep", label: "字符间分隔", type: "text", default: " " },
    { key: "wordSep", label: "词间分隔", type: "text", default: "/" },
  ],
  encode(t, p) {
    const words = String(t).toUpperCase().split(/\s+/).filter(Boolean);
    return words.map((w) => [...w].map((c) => MORSE[c] || "").filter(Boolean)
      .join(p.sep)).join(" " + p.wordSep + " ")
      .replace(/\./g, p.dot).replace(/-/g, p.dash);
  },
  decode(t, p) {
    let s = String(t).trim();
    if (p.dot !== ".") s = s.split(p.dot).join(".");
    if (p.dash !== "-") s = s.split(p.dash).join("-");
    s = s.replace(/\u00b7/g, ".").replace(/[_\u2212\u2013\u2014]/g, "-");
    s = s.replace(/\|/g, " / ");
    const std = morseStandardDecode(s);
    if (!std.includes("¿")) return std;
    const bin = morseBinaryDecode(s);
    return bin !== null ? bin : std;
  },
  detect(t) {
    const s = t.trim();
    if (!s.length) return 0;
    if (!/^[.\-\s/|_·]+$/.test(s)) return 0;
    return s.length > 5 && /[.\-]{2,}/.test(s) ? 0.75 : 0.1;
  },
});

/* ---------------- 培根 ---------------- */
const BACON24 = "ABCDEFGHIKLMNOPQRSTUVWXYZ"; // I/J、U/V 合并
const BACON26 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

register({
  id: "bacon",
  cat: "fancy",
  name: "培根密码",
  desc: "A/B 五位编码。24 字母表（I/J、U/V 合并）与 26 字母表两种变体，跳跃体（大小写）也能解。",
  tags: ["ctf"],
  params: [
    { key: "table", label: "字母表", type: "select", default: "24", options: [
      { value: "24", label: "24 字母（I/J、U/V 合并）" }, { value: "26", label: "26 字母" },
    ] },
    { key: "style", label: "编码输出", type: "select", default: "AB", options: [
      { value: "AB", label: "A/B" }, { value: "01", label: "0/1" }, { value: "ab", label: "a/b" },
    ] },
  ],
  encode(t, p) {
    const table = p.table === "26" ? BACON26 : BACON24;
    const norm = (c) => (p.table === "26" ? c : c.replace(/J/g, "I").replace(/V/g, "U"));
    const chars = { AB: ["A", "B"], "01": ["0", "1"], ab: ["a", "b"] }[p.style] || ["A", "B"];
    return [...String(t).toUpperCase().replace(/[^A-Z]/g, "")]
      .map((c) => {
        const i = table.indexOf(norm(c));
        if (i < 0) return "";
        return i.toString(2).padStart(5, "0").replace(/0/g, chars[0]).replace(/1/g, chars[1]);
      }).join(" ");
  },
  decode(t, p) {
    const table = p.table === "26" ? BACON26 : BACON24;
    let s = String(t);
    // 跳跃体：仅两种不同字符时，把出现较多者视作 A/B 由首字符决定
    if (/^[A-Za-z]+$/.test(s) && !/^[ABab01\s]+$/.test(s)) {
      const uniq = [...new Set(s.replace(/\s/g, ""))];
      if (uniq.length === 2) {
        const a = uniq[0], b = uniq[1];
        s = s.split(a).join("0").split(b).join("1");
      }
    }
    s = s.replace(/[^A-Za-z01]/g, "");
    s = s.replace(/A|a/g, "0").replace(/B|b/g, "1");
    const out = [];
    for (let i = 0; i + 5 <= s.length; i += 5) {
      const v = parseInt(s.substr(i, 5), 2);
      out.push(v < table.length ? table[v] : "?");
    }
    return out.join("");
  },
  detect(t) {
    const s = t.replace(/\s/g, "");
    if (!s.length) return 0;
    if (/^[ABab01]+$/.test(s)) return s.length % 5 === 0 && s.length >= 10 ? 0.55 : 0.2;
    return 0;
  },
});

/* ---------------- A1Z26 ---------------- */
register({
  id: "a1z26",
  cat: "fancy",
  name: "A1Z26 / 数字字母",
  desc: "1-26 与字母互转，支持空格/连字符/点分隔，也能按两位数自动切分。",
  params: [
    { key: "sep", label: "编码分隔", type: "text", default: "-" },
    { key: "auto", label: "解码自动切分（无分隔）", type: "bool", default: true },
  ],
  encode(t, p) {
    return [...String(t).toUpperCase().replace(/[^A-Z]/g, "")].map((c) => c.charCodeAt(0) - 64).join(p.sep);
  },
  decode(t, p) {
    const s = t.trim();
    if (/[\s\-.,]/.test(s)) {
      return s.split(/[^0-9]+/).filter(Boolean).map((n) => {
        const v = parseInt(n, 10);
        return v >= 1 && v <= 26 ? String.fromCharCode(64 + v) : "?";
      }).join("");
    }
    if (!p.auto) return "";
    let out = "", i = 0;
    while (i < s.length) {
      const two = parseInt(s.substr(i, 2), 10);
      if (two >= 10 && two <= 26) { out += String.fromCharCode(64 + two); i += 2; }
      else { const one = parseInt(s[i], 10); out += one >= 1 ? String.fromCharCode(64 + one) : "?"; i += 1; }
    }
    return out;
  },
  detect(t) {
    const s = t.trim();
    if (!/^[0-9\s\-.,]+$/.test(s)) return 0;
    const nums = s.split(/[^0-9]+/).filter(Boolean).map(Number);
    if (!nums.length) return 0;
    return nums.every((n) => n >= 1 && n <= 26) ? 0.5 : 0;
  },
});

/* ---------------- 敲击码（Polybius 5×5） ---------------- */
const TAP_TABLE = ["ABCDE", "FGHIK", "LMNOP", "QRSTU", "VWXYZ"];

register({
  id: "tap-code",
  cat: "fancy",
  name: "敲击码 / 棋盘码",
  desc: "5×5 Polybius 方阵，行点→列点；支持 11-55 数字对与 . / 敲击写法。",
  params: [{ key: "style", label: "输入样式", type: "select", default: "digit", options: [
    { value: "digit", label: "数字对 11..55" }, { value: "dots", label: "点划（. 与 空格）" },
  ] }],
  encode(t) {
    return [...String(t).toUpperCase().replace(/J/g, "I").replace(/[^A-Z]/g, "")]
      .map((c) => {
        for (let r = 0; r < 5; r++) {
          const col = TAP_TABLE[r].indexOf(c);
          if (col >= 0) return `${r + 1}${col + 1}`;
        }
        return "";
      }).join(" ");
  },
  decode(t, p) {
    if (p.style === "dots") {
      const groups = t.trim().split(/\s{2,}|\n/);
      return groups.map((g) => g.split(/\s+/).filter(Boolean).map((pair) => {
        const r = (pair.match(/\./g) || []).length;
        const c = (pair.match(/[\/|]/g) || []).length;
        return (r >= 1 && r <= 5 && c >= 1 && c <= 5) ? TAP_TABLE[r - 1][c - 1] : "?";
      }).join("")).join("");
    }
    const nums = t.replace(/[^0-9]/g, "");
    let out = "";
    for (let i = 0; i + 1 < nums.length; i += 2) {
      const r = +nums[i], c = nums[i + 1];
      out += (r >= 1 && r <= 5 && c >= 1 && c <= 5) ? TAP_TABLE[r - 1][c - 1] : "?";
    }
    return out;
  },
});

/* ---------------- 云影密码 / 01248 ---------------- */
register({
  id: "yunying",
  cat: "fancy",
  name: "云影密码 / 01248",
  desc: "只用 0/1/2/4/8 五个数字，0 分组，组内数字求和即字母序号。",
  tags: ["hot", "ctf"],
  encode(t) {
    const DIG = [8, 4, 2, 1];
    return [...String(t).toUpperCase().replace(/[^A-Z]/g, "")].map((c) => {
      let n = c.charCodeAt(0) - 64, s = "";
      for (const d of DIG) while (n >= d) { s += d; n -= d; }
      return s.split("").reverse().join("");
    }).join("0");
  },
  decode(t) {
    const groups = t.replace(/[^0-9]/g, "").split("0");
    return groups.map((g) => {
      const n = [...g].reduce((a, c) => a + +c, 0);
      return n >= 1 && n <= 26 ? String.fromCharCode(64 + n) : "";
    }).join("");
  },
  detect(t) {
    const s = t.replace(/[\s,]/g, "");
    return /^[01248]+$/.test(s) && s.length > 4 ? 0.45 : 0;
  },
});

/* ---------------- 元素周期表 ---------------- */
const ELEMENTS = ["H","He","Li","Be","B","C","N","O","F","Ne","Na","Mg","Al","Si","P","S","Cl","Ar","K","Ca","Sc","Ti","V","Cr","Mn","Fe","Co","Ni","Cu","Zn","Ga","Ge","As","Se","Br","Kr","Rb","Sr","Y","Zr","Nb","Mo","Tc","Ru","Rh","Pd","Ag","Cd","In","Sn","Sb","Te","I","Xe","Cs","Ba","La","Ce","Pr","Nd","Pm","Sm","Eu","Gd","Tb","Dy","Ho","Er","Tm","Yb","Lu","Hf","Ta","W","Re","Os","Ir","Pt","Au","Hg","Tl","Pb","Bi","Po","At","Rn","Fr","Ra","Ac","Th","Pa","U","Np","Pu","Am","Cm","Bk","Cf","Es","Fm","Md","No","Lr","Rf","Db","Sg","Bh","Hs","Mt","Ds","Rg","Cn","Nh","Fl","Mc","Lv","Ts","Og"];

register({
  id: "elements",
  cat: "fancy",
  name: "元素周期表密码",
  desc: "原子序数 ↔ 元素符号互转。解码支持「26 26 8」与「Fe Fe O」两种写法。",
  encode(t) {
    return [...String(t).toUpperCase().replace(/[^A-Z]/g, "")].map((c) => c.charCodeAt(0) - 64).join(" ");
  },
  decode(t) {
    const s = t.trim();
    if (/[A-Za-z]/.test(s)) {
      const toks = s.split(/[\s,]+/);
      return toks.map((tk) => {
        const i = ELEMENTS.findIndex((e) => e.toLowerCase() === tk.toLowerCase());
        return i >= 0 ? String.fromCharCode(65 + i) : "";
      }).join("");
    }
    return s.split(/[\s,]+/).filter(Boolean).map((n) => {
      const v = parseInt(n, 10);
      return v >= 1 && v <= 26 ? String.fromCharCode(64 + v) : "";
    }).join("");
  },
});

/* ---------------- 键盘位移 / 坐标 ---------------- */
const QWERTY = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"];
const QWERTY_SHIFT = ["!@#$%^&*()", "QWERTYUIOP", "ASDFGHJKL", "ZXCVBNM"];

register({
  id: "keyboard-shift",
  cat: "fancy",
  name: "键盘错位（左右移）",
  desc: "手放错位置时整段文字右移/左移一格；QWERTY 三行各自循环，含上档符号。",
  params: [{ key: "dir", label: "方向", type: "select", default: "left", options: [
    { value: "left", label: "整体左移一格（手指右偏）" }, { value: "right", label: "整体右移一格" },
  ] }],
  run(t, p) {
    const d = p.dir === "right" ? 1 : -1;
    const map = new Map();
    QWERTY.forEach((row, i) => {
      for (let k = 0; k < row.length; k++) {
        const from = row[(k + d + row.length) % row.length];
        map.set(from, row[k]);
        map.set(from.toUpperCase(), QWERTY_SHIFT[i][k]);
      }
    });
    let out = "";
    for (const ch of t) out += map.get(ch) || ch;
    return out;
  },
});

register({
  id: "keyboard-coord",
  cat: "fancy",
  name: "键盘坐标 / 手机九键",
  desc: "数字对表示 行-列 或 键位-次数：默认按手机九键（2 ABC…）解；可切 QWERTY 行列。",
  tags: ["ctf"],
  params: [{ key: "mode", label: "模式", type: "select", default: "t9", options: [
    { value: "t9", label: "手机九键（键号+次数）" }, { value: "t9seq", label: "手机九键连写（44 33 555）" },
    { value: "qwerty", label: "QWERTY 行列（11..34）" },
  ] }],
  run(t, p) {
    const T9 = { 2: "ABC", 3: "DEF", 4: "GHI", 5: "JKL", 6: "MNO", 7: "PQRS", 8: "TUV", 9: "WXYZ" };
    if (p.mode === "t9seq") {
      const chunks = t.trim().split(/\s+/).filter(Boolean);
      return chunks.map((c) => {
        const k = +c[0], n = c.length;
        return T9[k] ? (T9[k][n - 1] || "?") : (/[01]/.test(c) ? " " : "?");
      }).join("");
    }
    const pairs = t.replace(/[^0-9]/g, "").match(/\d{2}/g) || [];
    if (p.mode === "qwerty") {
      return pairs.map((pr) => {
        const r = +pr[0], c = +pr[1];
        if (r >= 1 && r <= 4 && QWERTY[r - 1] && c >= 1 && c <= QWERTY[r - 1].length) return QWERTY[r - 1][c - 1];
        return "?";
      }).join("");
    }
    return pairs.map((pr) => {
      const k = +pr[0], n = +pr[1];
      return T9[k] ? (T9[k][n - 1] || "?") : "?";
    }).join("");
  },
});

/* ---------------- DNA ---------------- */
register({
  id: "dna",
  cat: "fancy",
  name: "DNA 编码（ACGT）",
  desc: "每碱基 2 bit（A=00 C=01 G=10 T=11），可反转互补链；也支持 A/T、C/G 二进制映射。",
  params: [{ key: "map", label: "映射", type: "select", default: "acgt", options: [
    { value: "acgt", label: "A=00 C=01 G=10 T=11" }, { value: "atcg", label: "A=00 T=01 C=10 G=11" },
    { value: "comp", label: "反转互补后解码" },
  ] }],
  encode(t) {
    const map = { "00": "A", "01": "C", "10": "G", "11": "T" };
    let bits = "";
    for (const b of strBytes(t)) bits += b.toString(2).padStart(8, "0");
    let s = "";
    for (let i = 0; i < bits.length; i += 2) s += map[bits.substr(i, 2)];
    return s;
  },
  decode(t, p) {
    let s = t.toUpperCase().replace(/[^ACGTU]/g, "").replace(/U/g, "T");
    if (p.map === "comp") s = s.replace(/A/g, "x").replace(/T/g, "A").replace(/x/g, "T").replace(/C/g, "y").replace(/G/g, "C").replace(/y/g, "G");
    if (p.map === "atcg") s = s.replace(/T/g, "x").replace(/C/g, "T").replace(/x/g, "C");
    let bits = "";
    for (const c of s) bits += { A: "00", C: "01", G: "10", T: "11" }[c];
    const out = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.substr(i, 8), 2));
    return bytesStr(Uint8Array.from(out));
  },
  detect(t) {
    const s = t.replace(/\s/g, "").toUpperCase();
    return /^[ACGTU]+$/.test(s) && s.length >= 8 && s.length % 4 === 0 ? 0.4 : 0;
  },
});

/* ---------------- 栅栏 ---------------- */
register({
  id: "rail-fence",
  cat: "fancy",
  name: "栅栏密码",
  desc: "经典分组栅栏（按栏数分行再顺序读）与 W 型栅栏两种，解密切换栏数即可。",
  tags: ["ctf", "hot"],
  params: [
    { key: "rails", label: "栏数 / 分组数", type: "number", default: 2 },
    { key: "mode", label: "变体", type: "select", default: "group", options: [
      { value: "group", label: "分组栅栏（按列写按行读）" }, { value: "zigzag", label: "W 型栅栏" },
    ] },
  ],
  encode(t, p) {
    const n = Math.max(2, Number(p.rails) || 2);
    const s = String(t);
    if (p.mode === "zigzag") {
      const rows = Array.from({ length: n }, () => []);
      let r = 0, dir = 1;
      for (const ch of s) {
        rows[r].push(ch);
        if (r === 0) dir = 1; else if (r === n - 1) dir = -1;
        r += dir;
      }
      return rows.map((x) => x.join("")).join("");
    }
    const rows = Array.from({ length: n }, () => []);
    [...s].forEach((ch, i) => rows[i % n].push(ch));
    return rows.map((x) => x.join("")).join("");
  },
  decode(t, p) {
    const n = Math.max(2, Number(p.rails) || 2);
    const s = String(t).replace(/\s/g, "");
    const L = s.length;
    if (p.mode === "zigzag") {
      const pattern = [];
      let r = 0, dir = 1;
      for (let i = 0; i < L; i++) {
        pattern.push(r);
        if (r === 0) dir = 1; else if (r === n - 1) dir = -1;
        r += dir;
      }
      const counts = Array(n).fill(0);
      pattern.forEach((x) => counts[x]++);
      const rows = [];
      let idx = 0;
      for (let k = 0; k < n; k++) { rows.push([...s.substr(idx, counts[k])]); idx += counts[k]; }
      return pattern.map((x) => rows[x].shift()).join("");
    }
    const base = Math.ceil(L / n);
    const rows = [];
    let idx = 0;
    for (let k = 0; k < n; k++) {
      const len = k < L % n || L % n === 0 ? base : base - 1;
      rows.push([...s.substr(idx, len)]); idx += len;
    }
    let out = "";
    for (let i = 0; i < base; i++) for (let k = 0; k < n; k++) if (rows[k][i] !== undefined) out += rows[k][i];
    return out;
  },
});

/* ---------------- Brainfuck ---------------- */
function brainfuck(code, input = "") {
  const clean = code.replace(/[^+\-<>.,\[\]]/g, "");
  const out = [];
  const stack = [];
  const jump = new Int32Array(clean.length).fill(-1);
  for (let i = 0; i < clean.length; i++) {
    if (clean[i] === "[") stack.push(i);
    else if (clean[i] === "]") { const j = stack.pop(); jump[i] = j; jump[j] = i; }
  }
  const tape = new Uint8Array(65536);
  let ptr = 0, ip = 0, steps = 0, inp = 0;
  const inpBytes = strBytes(input);
  while (ip < clean.length && steps < 3e7) {
    steps++;
    switch (clean[ip]) {
      case "+": tape[ptr] = (tape[ptr] + 1) & 255; break;
      case "-": tape[ptr] = (tape[ptr] - 1) & 255; break;
      case ">": ptr = (ptr + 1) & 65535; break;
      case "<": ptr = (ptr - 1) & 65535; break;
      case ".": out.push(tape[ptr]); break;
      case ",": tape[ptr] = inp < inpBytes.length ? inpBytes[inp++] : 0; break;
      case "[": if (!tape[ptr]) ip = jump[ip]; break;
      case "]": if (tape[ptr]) ip = jump[ip]; break;
    }
    ip++;
  }
  return { bytes: Uint8Array.from(out), steps };
}

register({
  id: "brainfuck",
  cat: "fancy",
  name: "Brainfuck 执行",
  desc: "内置 BF 解释器（65536 格、3000 万步上限）。Ook! / 短码 请先用「Ook! 转 BF」处理。",
  tags: ["hot", "ctf"],
  params: [{ key: "input", label: "程序需要读取的输入（,）", type: "text", default: "" }],
  run(t, p) {
    const r = brainfuck(t, p.input || "");
    const txt = bytesStr(r.bytes);
    const hex = hexOf(r.bytes);
    return `[执行 ${r.steps} 步，输出 ${r.bytes.length} 字节]\n\n` +
      (txt.replace(/[^\x09\x0a\x0d\x20-\x7e\u4e00-\u9fff]/g, "") || "(无可打印字符)") +
      `\n\n[hex] ${hex.slice(0, 2000)}`;
  },
  detect(t) {
    const s = t.replace(/\s/g, "");
    if (s.length < 10) return 0;
    const bf = s.replace(/[^+\-<>.,\[\]]/g, "").length;
    return bf / s.length > 0.9 && /\[/.test(s) && /[+.]/.test(s) ? 0.8 : 0;
  },
});

register({
  id: "ook",
  cat: "fancy",
  name: "Ook! / 变体转 Brainfuck",
  desc: "把 Ook! (Ook. Ook?) 与常见变体转成标准 BF 字符，再交给「Brainfuck 执行」。",
  run(t) {
    let s = t.replace(/\s+/g, " ");
    s = s.replace(/Ook\. Ook\?/g, ">").replace(/Ook\? Ook\./g, "<")
      .replace(/Ook\. Ook\./g, "+").replace(/Ook! Ook!/g, "-")
      .replace(/Ook! Ook\./g, ".").replace(/Ook\. Ook!/g, ",")
      .replace(/Ook! Ook\?/g, "[").replace(/Ook\? Ook!/g, "]");
    const out = s.replace(/[^+\-<>.,\[\]]/g, "");
    return out || "未识别到 Ook! 模式";
  },
  detect(t) { return /Ook[.!?] Ook[.!?]/.test(t) ? 0.95 : 0; },
});

/* ---------------- 猪圈密码速查 ---------------- */
register({
  id: "pigpen-ref",
  cat: "fancy",
  name: "猪圈密码对照表",
  desc: "九宫格 / X 格的 A-Z 对照关系速查（符号题对着表换字母）。",
  kind: "guide",
  run() {
    return [
      "猪圈密码（Pigpen / 共济会）字母对照：",
      "",
      "A  ┘ (无点,左上格)      B  ┐ (无点,上中格)      C  ┌ (无点,右上格)",
      "D  ┤ (无点,左中格)      E  □ (无点,中心格)      F  ├ (无点,右中格)",
      "G  └ (无点,左下格)      H  ┴ (无点,下中格)      I  ┘ (无点,右下格)",
      "",
      "J  ┘• (带点,左上格)     K  ┐• L ┌•  M ┤•  N □•  O ├•  P └•  Q ┴•  R ┘•",
      "S  ▽ (X 格上方)  T  ◁ (X 格左)  U  ▽ (X 格右)  V  ▷ (X 格下)",
      "W  X 的四个内三角，X  ╳ 形中心，Y  内三角，Z  内三角",
      "",
      "实用判据：",
      "1) 符号由「方框的四条边 + 内部点」组合 → 九宫格系（A-I 无点，J-R 带点）；",
      "2) 符号是三角/斜线组合 → X 格系（S-Z）；",
      "3) 现代题目常自造变体（如加数字点表示第几组），先数「不同符号总数」再推。",
      "",
      "建议流程：截图 → 逐符号对照本表 → 得到字母串 → 再进「一把梭」试编码/凯撒。",
    ].join("\n");
  },
});

/* ---------------- 与佛论禅 / 核心价值观 / JSFuck 识别 ---------------- */
register({
  id: "cn-fancy-identify",
  cat: "fancy",
  name: "中文本土编码识别",
  desc: "识别 与佛论禅/新佛曰、社会主义核心价值观编码、颜文字、AAEncode/JSFuck 等，给出解码路径。",
  kind: "guide",
  run(t) {
    const s = t.trim();
    const rows = [];
    const add = (name, hit, how) => rows.push(`${hit ? "✔" : "·"} ${name}\n    ${how}`);
    add("与佛论禅 / 新佛曰", /佛曰|如是我闻|波羅蜜|般若/.test(s),
      "特征词「佛曰：」「如是我闻」。码表随版本不同，需用同版本工具解；本工具可先做 UTF-8/Unicode 检查。");
    add("社会主义核心价值观编码", /富强|民主|文明|和谐|自由|平等|公正|法治|爱国|敬业|诚信|友善/.test(s),
      "十二词循环出现即为核心价值观编码：把词对映射为十进制/十六进制再转字节。");
    add("JSFuck", /^[\[\]()!+]+$/.test(s.replace(/\s/g, "")) && s.length > 60,
      "仅由 []()!+ 组成 → JSFuck，本质是 JavaScript 表达式，需在浏览器控制台/Node 执行。");
    add("AAEncode / JJEncode", /ﾟ|ω|ﾉ|ᗜ|꒰/.test(s) || /\\u[0-9a-f]{4}/i.test(s) && s.includes("$"),
      "颜文字包裹 + $ 变量 → AAEncode；纯 \\u 转义 + $ → JJEncode。去掉装饰后在 Node 中 runInNewContext 执行。");
    add("Base100 / emoji 编码", /\p{Emoji}/u.test(s) && !/[A-Za-z0-9]/.test(s),
      "全是 emoji/符号 → base100 系，需题目的 100 符号表；用「Base100（表情编码）」操作。");
    add("中文电码", /^[\d\s]{16,}$/.test(s) && s.replace(/\s/g, "").length % 4 === 0,
      "四位一组数字 → 中文电码（电报码），按码表逐组查汉字。");
    return "本土编码识别结果：\n\n" + rows.join("\n\n") +
      "\n\n提示：识别不出时，先用「一把梭」跑一遍通用解码链，再按上面的路径逐个试。";
  },
});
