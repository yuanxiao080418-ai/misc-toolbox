/*
 * document.js — 文档 / 办公文件：PDF 结构、Office（docx/pptx/xlsx）内嵌对象、OLE 旧文档。
 */
import {
  strBytes, bytesStr, hexOf, fmtSize, inflateZlib, concatBytes, printableRatio, looksLikeText, esc,
} from "./util.js";
import { parseZip } from "./archive.js";
import { register } from "./registry.js";

/* ---------------- PDF ---------------- */
function pdfObjects(bytes) {
  const text = bytesStr(bytes);
  const objs = [];
  const re = /(\d+)\s+(\d+)\s+obj\b/g;
  let m;
  while ((m = re.exec(text))) {
    const start = m.index;
    const end = text.indexOf("endobj", start);
    objs.push({ num: +m[1], start, end: end < 0 ? text.length : end, body: text.slice(start, end < 0 ? text.length : end) });
  }
  return objs;
}

register({
  id: "pdf-structure",
  cat: "document",
  name: "PDF 结构 / 内嵌对象",
  desc: "解析 PDF 对象表、FlateDecode 流、页面/图片/字体统计，提取文本与流内明文，检测 %%EOF 之后的附加数据。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [{ key: "text", label: "尝试提取正文文本", type: "bool", default: true }],
  runFile: async (bytes, p, ctx) => {
    if (bytesStr(bytes.subarray(0, 5)) !== "%PDF-") throw new Error("不是 PDF");
    const text = bytesStr(bytes);
    const objs = pdfObjects(bytes);
    const streams = [];
    for (const o of objs) {
      const i = o.body.indexOf("stream");
      if (i < 0) continue;
      const dict = o.body.slice(0, i);
      let dataStart = o.start + i + 6;
      while (bytes[dataStart] === 0x0d || bytes[dataStart] === 0x0a) dataStart++;
      const endIdx = o.body.lastIndexOf("endstream");
      const dataEnd = endIdx > 0 ? o.start + endIdx : o.end;
      let raw = bytes.subarray(dataStart, dataEnd);
      let dec = null;
      if (/FlateDecode/.test(dict)) { try { dec = await inflateZlib(raw); } catch { dec = null; } }
      else dec = raw;
      streams.push({ obj: o.num, dict: dict.slice(0, 200), rawLen: raw.length, dec });
    }
    const eofIdx = text.lastIndexOf("%%EOF");
    const trailing = eofIdx >= 0 ? bytes.length - (eofIdx + 5) : 0;
    const typeCount = (k) => (text.match(new RegExp("/" + k + "\\b", "g")) || []).length;
    let extracted = "";
    if (p.text) {
      for (const s of streams) {
        if (!s.dec) continue;
        const t = bytesStr(s.dec);
        const pieces = t.match(/\((?:\\.|[^\\)])*\)/g) || [];
        if (pieces.length) extracted += pieces.map((x) => x.slice(1, -1).replace(/\\([nrt()\\])/g, (mm, c) => ({ n: "\n", r: "\r", t: "\t" }[c] || c))).join("") + "\n";
      }
    }
    const imgStreams = streams.filter((s) => /DCTDecode|JPXDecode|FlateDecode/.test(s.dict) && /\/Image/.test(s.dict));
    const files = [];
    imgStreams.slice(0, 20).forEach((s, i) => {
      if (s.dec && s.dec.length > 100) files.push({ name: `pdf_stream_${s.obj}.bin`, mime: "application/octet-stream", bytes: s.dec });
    });
    return {
      text: [
        `PDF ${fmtSize(bytes.length)}　对象 ${objs.length}　流 ${streams.length}　图片流 ${imgStreams.length}`,
        `页面对象 /Page ${typeCount("Page")}　字体 ${typeCount("Font")}　加密 ${/\/Encrypt/.test(text) ? "有（需口令）" : "无"}`,
        trailing > 0 ? `⚠ %%EOF 之后还有 ${trailing} 字节：${hexOf(bytes.subarray(eofIdx + 5, eofIdx + 69))}` : "尾部无附加数据",
        "",
        extracted ? "提取的正文片段：\n" + extracted.slice(0, 3000) : "（未提取到正文文本，可能是扫描件/图片型 PDF）",
        "",
        "提示：",
        "· 图片型 PDF 直接用「内嵌文件雕刻」扫内层 PNG/JPEG；",
        "· 加密 PDF 用 qpdf --decrypt 或 pdf2john + john；",
        "· 表单字段 /JavaScript /Launch 动作常在对象字典里，搜 /JS 与 /OpenAction。",
      ].join("\n"),
      files,
    };
  },
});

register({
  id: "office-unpack",
  cat: "document",
  name: "Office 拆包（docx/xlsx/pptx）",
  desc: "OOXML 本质是 zip：列出全部部件、导出 media 图片、抽取文档正文文本与批注/隐藏文字线索。",
  tags: ["hot", "ctf"],
  kind: "file",
  params: [
    { key: "text", label: "抽取正文文本", type: "bool", default: true },
    { key: "media", label: "导出 media 图片", type: "bool", default: true },
  ],
  runFile: async (bytes, p, ctx) => {
    const z = parseZip(bytes);
    const rows = z.entries.map((e) => `${e.name}  ${fmtSize(e.uncompSize)}`);
    const files = [];
    let docText = "";
    for (const e of z.entries) {
      if (e.encrypted) continue;
      const comp = bytes.subarray(e.dataOff, e.dataOff + e.compSize);
      let data = null;
      try { data = e.method === 0 ? comp : e.method === 8 ? await inflateRawSafe(comp) : null; } catch {}
      if (!data) continue;
      if (p.text && /(word\/document\.xml|ppt\/slides\/slide\d+\.xml|xl\/sharedStrings\.xml|word\/comments\.xml|ppt\/notesSlides\/.*\.xml)$/.test(e.name)) {
        const xml = bytesStr(data);
        const texts = [...xml.matchAll(/<a:t>([^<]*)<\/a:t>|<w:t[^>]*>([^<]*)<\/w:t>|<t[^>]*>([^<]*)<\/t>/g)].map((m) => m[1] || m[2] || m[3] || "");
        if (texts.join("").trim()) docText += `\n— ${e.name} —\n${texts.join("")}\n`;
      }
      if (p.media && /(word\/media\/|ppt\/media\/|xl\/media\/)/.test(e.name)) {
        files.push({ name: e.name.split("/").pop(), mime: "application/octet-stream", bytes: data });
      }
    }
    return {
      text: [
        `OOXML 包（${ctx.name || ""}）${z.entries.length} 个部件`,
        "", rows.join("\n"),
        "", docText ? "正文文本：" + docText.slice(0, 4000) : "（无正文文本或未开启抽取）",
        "",
        "常见考点：",
        "· ppt/media 里多出的图片（比页面显示的多）→ 隐藏页；",
        "· ppt/slides/slideN.xml 中 off-slide 坐标（x/y 巨大）→ 页面外的隐藏文字；",
        "· docProps/app.xml 的 Company / word/comments.xml → 作者与批注线索；",
        "· xl/worksheets 里隐藏行列（hidden=\"1\"）。",
      ].join("\n"),
      files,
    };
  },
});

async function inflateRawSafe(b) {
  const { inflateRaw } = await import("./util.js");
  return inflateRaw(b);
}

register({
  id: "ole-doc",
  cat: "document",
  name: "旧版 Office / OLE 分析",
  desc: "doc/xls/ppt（OLE2）结构识别、UTF-16 字符串提取、内嵌对象雕刻指引。",
  kind: "file",
  runFile: async (bytes, p, ctx) => {
    const head = hexOf(bytes.subarray(0, 8));
    if (!head.startsWith("d0cf11e0a1b11ae1")) throw new Error("不是 OLE2 复合文档");
    const t = bytesStr(bytes);
    const u16 = [];
    let cur = "";
    for (let i = 0; i + 1 < bytes.length; i += 2) {
      const lo = bytes[i], hi = bytes[i + 1];
      if (hi === 0 && lo >= 32 && lo < 127) cur += String.fromCharCode(lo);
      else { if (cur.length >= 6) u16.push(cur); cur = ""; }
    }
    const asc = (t.match(/[\x20-\x7e]{8,}/g) || []).slice(0, 120);
    return {
      text: [
        `OLE2 复合文档 ${fmtSize(bytes.length)}`,
        "", "UTF-16 字符串（前 60 条）：", ...u16.slice(0, 60).map((s) => "  " + s),
        "", "ASCII 串（前 40 条）：", ...asc.slice(0, 40).map((s) => "  " + s),
        "", "进一步：",
        "  oletools: olevba x.doc（宏）、oleid、rtfobj",
        "  office2john x.doc > h; john h --wordlist=rockyou.txt（文档口令）",
        "  老 .doc 的隐藏文字可用 wvText / antiword 转文本再搜 flag",
      ].join("\n"),
    };
  },
});
