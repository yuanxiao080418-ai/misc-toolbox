/*
 * qr.js — 二维码 / 条码：zxing-wasm 解码（QR、DataMatrix、Aztec、PDF417、一维码全集）。
 * 也提供二维码结构分析（版本/纠错等级/掩码）与「二维码残缺/遮挡」修复建议。
 */
import { strBytes, bytesStr, hexOf, esc } from "./util.js";
import { register } from "./registry.js";

let zxingReady = null;

export async function getZxing() {
  if (zxingReady) return zxingReady;
  zxingReady = (async () => {
    const base = new URL("public/wasm/zxing/reader/", document.baseURI).href;
    const mod = await import(/* @vite-ignore */ new URL("index.js", base).href);
    await mod.prepareZXingModule({
      overrides: {
        locateFile: (path) => new URL(path, base).href,
      },
    });
    return mod;
  })();
  return zxingReady;
}

register({
  id: "barcode-decode",
  cat: "qr",
  name: "二维码 / 条码解码",
  desc: "zxing-wasm 全格式解码：QR、MicroQR、DataMatrix、Aztec、PDF417、Code128/39/93、EAN、ITF、Codabar。可勾选「暴力模式」处理模糊/低对比。",
  tags: ["hot", "ctf"],
  kind: "file",
  params: [
    { key: "formats", label: "格式（空=全部可读）", type: "select", default: "", options: [
      { value: "", label: "全部" }, { value: "QRCode", label: "仅 QR" }, { value: "DataMatrix", label: "仅 DataMatrix" },
      { value: "Aztec", label: "仅 Aztec" }, { value: "PDF417", label: "仅 PDF417" }, { value: "linear", label: "仅一维码" },
    ] },
    { key: "harder", label: "暴力模式（tryHarder）", type: "bool", default: true },
    { key: "invert", label: "允许反色", type: "bool", default: true },
  ],
  runFile: async (bytes, p, ctx) => {
    const zx = await getZxing();
    const blob = new Blob([bytes], { type: ctx.type || "image/png" });
    const file = new File([blob], ctx.name || "qr.png", { type: ctx.type || "image/png" });
    const formats = p.formats === "linear" ? ["Code128", "Code39", "Code93", "Codabar", "EAN13", "EAN8", "ITF", "UPC-A", "UPC-E"] : p.formats ? [p.formats] : ["AllReadable"];
    const res = await zx.readBarcodesFromImageFile(file, {
      formats,
      tryHarder: !!p.harder,
      tryRotate: true,
      tryInvert: !!p.invert,
      maxNumberOfSymbols: 8,
    });
    if (!res || !res.length) {
      return { text: "未识别到码。\n\n建议：先用「图像分析」把图放大 / 二值化 / 反色；被遮挡的二维码需要修补三个定位角（用画图工具补黑块），或用 zbarimg 再试。" };
    }
    const rows = res.map((r, i) => `#${i + 1} [${r.format}] ${r.text}\n    字节：${r.bytes ? hexOf(r.bytes).slice(0, 200) : "—"}\n    位置：${r.position ? JSON.stringify(r.position).slice(0, 160) : "—"}`);
    return { text: `识别到 ${res.length} 个码：\n\n` + rows.join("\n\n") };
  },
});

register({
  id: "qr-structure",
  cat: "qr",
  name: "二维码结构分析",
  desc: "读 QR 的尺寸推出模块数/版本/纠错等级/掩码，判断是否为拼接二维码或需要补定位角。",
  kind: "file",
  runFile: async (bytes, p, ctx) => {
    const zx = await getZxing();
    const blob = new Blob([bytes], { type: ctx.type || "image/png" });
    const file = new File([blob], ctx.name || "qr.png", { type: ctx.type || "image/png" });
    let res = [];
    try { res = await zx.readBarcodesFromImageFile(file, { formats: ["QRCode"], tryHarder: true, tryInvert: true }); } catch {}
    const lines = [];
    if (res && res.length) {
      for (const r of res) {
        const ver = r.version || "?";
        const ec = { L: "L(7%)", M: "M(15%)", Q: "Q(25%)", H: "H(30%)" }[r.ecLevel] || r.ecLevel || "?";
        lines.push(`版本 ${ver}（${r.version ? 17 + 4 * r.version : "?"}×${r.version ? 17 + 4 * r.version : "?"} 模块）　纠错 ${ec}　掩码 ${r.maskPattern ?? "?"}`);
      }
      lines.push("", "解读：纠错等级越低可藏数据越多；H 级常见于「中间贴图仍能扫」的题。");
    } else {
      lines.push("没扫出来，可能：定位角被裁、对比度太低、或是拼接图。");
    }
    return { text: lines.join("\n") };
  },
});

register({
  id: "stegdetect-guide",
  cat: "imgstego",
  name: "JPEG 隐写检测（JSteg/JPHide/OutGuess/F5）",
  desc: "按文件特征判断用了哪种 JPEG 隐写工具，并给出对应提取命令（浏览器无法内嵌这些工具）。",
  kind: "file",
  runFile: async (bytes, p, ctx) => {
    const head = hexOf(bytes.subarray(0, 4));
    const name = (ctx.name || "").toLowerCase();
    const rows = [`文件 ${ctx.name || ""}（${bytes.length} 字节，头 ${head}）`];
    const str = bytesStr(bytes.subarray(0, Math.min(bytes.length, 65536)));
    if (/OutGuess|outguess/i.test(str)) rows.push("· 发现 OutGuess 标记 → 用 outguess -r -k <key> in.jpg out.txt");
    if (/JPHIDE|jphide/i.test(str)) rows.push("· 发现 JPHide 标记 → 用 jphide/jpseek + 口令提取");
    if (/steghide/i.test(str)) rows.push("· 发现 steghide 标记 → 本工具「steghide 提取」可直接试");
    rows.push("", "检测与提取命令：", 
      "  stegdetect x.jpg                      # 判断 JSteg/JPHide/OutGuess/F5",
      "  stegseek x.jpg rockyou.txt            # steghide 口令爆破（最快）",
      "  steghide extract -sf x.jpg            # 本工具已内置 WASM 版，可直接试",
      "  outguess -r -k key x.jpg out.txt      # OutGuess",
      "  java -jar DigDeep.jar x.jpg 0 0       # F5 类",
      "  jsteg reveal x.jpg out.bin            # JSteg",
      "", "通用思路：",
      "1) 先跑「JPEG 结构与 EXIF」看尾部附加数据（很多题就是 cat 在 FFD9 后）；",
      "2) 再试 steghide（无口令 / 常见口令）；",
      "3) 都不行才上 F5/JSteg（需要原始压缩参数，多半要题目给线索）。");
    return { text: rows.join("\n") };
  },
});
