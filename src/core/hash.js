/*
 * hash.js — 哈希 / 校验：MD5、SHA 家族、CRC32、Adler32、HMAC、识别与文件校验。
 */
import { strBytes, hexOf, md5, crc32Hex, adler32, digest, fmtSize } from "./util.js";
import { register } from "./registry.js";

register({
  id: "md5",
  cat: "hash",
  name: "MD5",
  desc: "纯 JS MD5（与标准实现逐位一致），常用于校验与「提交 md5 值」类题。",
  tags: ["hot"],
  params: [{ key: "upper", label: "大写", type: "bool", default: false }],
  run(t, p) {
    const h = hexOf(md5(strBytes(t)));
    return p.upper ? h.toUpperCase() : h;
  },
});

register({
  id: "sha-family",
  cat: "hash",
  name: "SHA 家族",
  desc: "SHA-1 / 256 / 384 / 512 一次输出全部摘要（WebCrypto）。",
  tags: ["hot"],
  run: async (t) => {
    const b = strBytes(t);
    const algs = ["SHA-1", "SHA-256", "SHA-384", "SHA-512"];
    const out = [];
    for (const a of algs) {
      try { out.push(a.padEnd(8) + hexOf(await digest(a, b))); }
      catch (e) { out.push(a + " 不可用：" + e.message); }
    }
    return out.join("\n");
  },
});

register({
  id: "crc-checksum",
  cat: "hash",
  name: "CRC32 / Adler32",
  desc: "CRC32（zip/png 同款多项式）与 Adler32，输出十进制与十六进制，便于核对文件块校验。",
  run(t) {
    const b = strBytes(t);
    const c = crc32Hex(b);
    return `CRC32   ${c}  (dec ${parseInt(c, 16)})\nAdler32 ${adler32(b).toString(16).padStart(8, "0")}  (dec ${adler32(b)})`;
  },
});

register({
  id: "hmac",
  cat: "hash",
  name: "HMAC-SHA256",
  desc: "用密钥计算 HMAC-SHA256，验证签名/口令派生类题目。",
  params: [{ key: "key", label: "密钥", type: "text", default: "" }],
  run: async (t, p) => {
    const key = await crypto.subtle.importKey("raw", strBytes(p.key || ""), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const sig = await crypto.subtle.sign("HMAC", key, strBytes(t));
    return hexOf(new Uint8Array(sig));
  },
});

register({
  id: "hash-identify",
  cat: "hash",
  name: "哈希类型识别",
  desc: "按长度与字符集判断 32/40/64/128 位十六进制、bcrypt、MySQL、NTLM 等类型。",
  run(t) {
    const s = t.trim();
    const rows = [];
    if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(s)) rows.push("bcrypt（$2a/$2b/$2y，cost 可见）");
    if (/^\$1\$[./A-Za-z0-9]{8}\$[./A-Za-z0-9]{22}$/.test(s)) rows.push("MD5crypt（Unix $1$）");
    if (/^\$5\$/.test(s)) rows.push("SHA-256crypt（$5$）");
    if (/^\$6\$/.test(s)) rows.push("SHA-512crypt（$6$）");
    if (/^[0-9a-f]{16}$/i.test(s)) rows.push("16 hex：MySQL 旧版 / CRC64 / 半截 MD5");
    if (/^[0-9a-f]{32}$/i.test(s)) rows.push("32 hex：MD5 / NTLM / MD4 / LM(半)");
    if (/^[0-9a-f]{40}$/i.test(s)) rows.push("40 hex：SHA-1 / MySQL5 / RIPEMD-160");
    if (/^[0-9a-f]{56}$/i.test(s)) rows.push("56 hex：SHA-224");
    if (/^[0-9a-f]{64}$/i.test(s)) rows.push("64 hex：SHA-256 / SHA3-256 / BLAKE2s");
    if (/^[0-9a-f]{96}$/i.test(s)) rows.push("96 hex：SHA-384");
    if (/^[0-9a-f]{128}$/i.test(s)) rows.push("128 hex：SHA-512 / Whirlpool");
    if (/^[A-Za-z0-9+/]{22}==$/.test(s)) rows.push("Base64 22+==：SHA-1 的 base64 形式");
    if (!rows.length) rows.push("未匹配常见格式：可能是加盐哈希（带 : 分隔）、自制编码或截断值");
    return [`输入长度 ${s.length}，字符集 ${/^[0-9a-f]+$/i.test(s) ? "hex" : "混合"}`, "", ...rows,
      "", "破解建议：", "  hashcat -m 0 <hash> rockyou.txt        # MD5", "  hashcat -m 1000 <hash> rockyou.txt     # NTLM",
      "  hashcat -m 1400 <hash> rockyou.txt     # SHA-256", "  hashcat -m 3200 <hash> rockyou.txt     # bcrypt"].join("\n");
  },
});

register({
  id: "file-hash",
  cat: "hash",
  name: "文件哈希 / 校验",
  desc: "拖入文件计算 MD5 + SHA-1/256/512 + CRC32，并给出大小与熵。",
  kind: "file",
  runFile: async (bytes, p, ctx) => {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const out = [`文件 ${ctx && ctx.name ? ctx.name : ""}  ${fmtSize(b.length)}`, ""];
    out.push("MD5     " + hexOf(md5(b)));
    for (const a of ["SHA-1", "SHA-256", "SHA-512"]) {
      try { out.push(a.padEnd(8) + hexOf(await digest(a, b))); } catch {}
    }
    out.push("CRC32   " + crc32Hex(b));
    return { text: out.join("\n") };
  },
});
