/*
 * traffic.js — 流量分析：pcap / pcapng 解析、协议统计、HTTP 对象提取、DNS、ICMP 隧道、
 *              TCP 流重组、USB HID 键盘还原、WebShell 流量特征识别。
 */
import {
  strBytes, bytesStr, hexOf, fmtSize, fmtTime, printableRatio, gzipInflate, concatBytes, esc, looksLikeText,
} from "./util.js";
import { register } from "./registry.js";

/* ================= 容器解析 ================= */
export function parseCapture(bytes) {
  if (!bytes || bytes.length < 24) throw new Error("文件过小，不是 pcap/pcapng（至少 24 字节）");
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = dv.getUint32(0, false);
  if (magic === 0x0a0d0d0a) return parsePcapng(bytes);
  if (magic === 0xa1b2c3d4 || magic === 0xd4c3b2a1 || magic === 0xa1b23c4d || magic === 0x4d3cb2a1) {
    return parsePcap(bytes);
  }
  throw new Error("不是 pcap/pcapng（魔数 " + magic.toString(16) + "）");
}

function parsePcap(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = dv.getUint32(0, false);
  const le = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1;
  const nano = magic === 0xa1b23c4d || magic === 0x4d3cb2a1;
  const linktype = dv.getUint32(20, le);
  const packets = [];
  let off = 24;
  while (off + 16 <= bytes.length) {
    const tsSec = dv.getUint32(off, le);
    const tsFrac = dv.getUint32(off + 4, le);
    const incl = dv.getUint32(off + 8, le);
    const orig = dv.getUint32(off + 12, le);
    if (off + 16 + incl > bytes.length) break;
    packets.push({ ts: tsSec * 1000 + (nano ? tsFrac / 1e6 : tsFrac / 1e3), data: bytes.subarray(off + 16, off + 16 + incl), origLen: orig, index: packets.length + 1 });
    off += 16 + incl;
  }
  return { linktype, packets, format: nano ? "pcap(ns)" : "pcap" };
}

function parsePcapng(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const packets = [];
  let off = 0, linktype = 1, le = true;
  while (off + 12 <= bytes.length) {
    const type = dv.getUint32(off, le);
    const len = dv.getUint32(off + 4, le);
    if (len < 12 || off + len > bytes.length) break;
    if (type === 0x0a0d0d0a) {
      const bom = dv.getUint32(off + 8, false);
      le = bom === 0x4d3c2b1a;
      off += len; continue;
    }
    if (type === 1) { // IDB
      linktype = dv.getUint16(off + 8, le);
    } else if (type === 6) { // EPB
      const ifId = dv.getUint32(off + 8, le);
      const tsHigh = dv.getUint32(off + 12, le);
      const tsLow = dv.getUint32(off + 16, le);
      const capLen = dv.getUint32(off + 20, le);
      const origLen = dv.getUint32(off + 24, le);
      const ts = (tsHigh * 4294967296 + tsLow) / 1000;
      packets.push({ ts, data: bytes.subarray(off + 28, off + 28 + capLen), origLen, index: packets.length + 1, ifId });
    } else if (type === 3) { // SPB
      const origLen = dv.getUint32(off + 8, le);
      packets.push({ ts: 0, data: bytes.subarray(off + 12, off + 12 + origLen), origLen, index: packets.length + 1 });
    }
    off += len;
  }
  return { linktype, packets, format: "pcapng" };
}

/* ================= 协议解码 ================= */
function macStr(b, o) {
  return [...b.subarray(o, o + 6)].map((x) => x.toString(16).padStart(2, "0")).join(":");
}

function decodeFrame(pktData, linktype) {
  let p = 0, etherType = null;
  if (linktype === 1) { // Ethernet
    if (pktData.length < 14) return null;
    etherType = (pktData[12] << 8) | pktData[13];
    p = 14;
    while (etherType === 0x8100 && p + 4 <= pktData.length) { etherType = (pktData[p + 2] << 8) | pktData[p + 3]; p += 4; }
  } else if (linktype === 113) { // Linux SLL
    if (pktData.length < 16) return null;
    etherType = (pktData[14] << 8) | pktData[15];
    p = 16;
  } else if (linktype === 101 || linktype === 12 || linktype === 228) {
    etherType = 0x0800; p = 0;
  } else if (linktype === 0) { // BSD null
    etherType = 0x0800; p = 4;
  } else if (linktype === 249) { // USBPcap
    return decodeUsbpcap(pktData);
  } else if (linktype === 220) { // USB Linux
    return { proto: "USB", payload: pktData, raw: pktData, note: "linux usb" };
  } else {
    return { proto: "LINK" + linktype, payload: pktData, raw: pktData };
  }
  if (etherType === 0x0806) return { proto: "ARP", raw: pktData.subarray(p) };
  if (etherType !== 0x0800 && etherType !== 0x86dd) return { proto: "ETH" + etherType.toString(16), raw: pktData.subarray(p) };
  return decodeIp(pktData.subarray(p), etherType === 0x86dd);
}

function decodeIp(ip, v6) {
  if (v6) {
    if (ip.length < 40) return null;
    const next = ip[6];
    const src = [...ip.subarray(8, 24)].map((x) => x.toString(16).padStart(2, "0")).join("").replace(/(.{4})/g, "$1:").replace(/:$/, "");
    const dst = [...ip.subarray(24, 40)].map((x) => x.toString(16).padStart(2, "0")).join("").replace(/(.{4})/g, "$1:").replace(/:$/, "");
    return decodeL4(ip.subarray(40), next, src, dst, 6);
  }
  if (ip.length < 20) return null;
  const ihl = (ip[0] & 0xf) * 4;
  const proto = ip[9];
  const src = [...ip.subarray(12, 16)].join(".");
  const dst = [...ip.subarray(16, 20)].join(".");
  return decodeL4(ip.subarray(ihl), proto, src, dst, 4);
}

function decodeL4(seg, proto, src, dst, ipVer) {
  if (proto === 6) {
    if (seg.length < 20) return null;
    const sport = (seg[0] << 8) | seg[1], dport = (seg[2] << 8) | seg[3];
    const seq = ((seg[4] << 24) | (seg[5] << 16) | (seg[6] << 8) | seg[7]) >>> 0;
    const ack = ((seg[8] << 24) | (seg[9] << 16) | (seg[10] << 8) | seg[11]) >>> 0;
    const off = (seg[12] >> 4) * 4;
    const flags = seg[13];
    return { proto: "TCP", src, dst, sport, dport, seq, ack, flags, payload: seg.subarray(off), ipVer };
  }
  if (proto === 17) {
    if (seg.length < 8) return null;
    return { proto: "UDP", src, dst, sport: (seg[0] << 8) | seg[1], dport: (seg[2] << 8) | seg[3], payload: seg.subarray(8), ipVer };
  }
  if (proto === 1) {
    if (seg.length < 4) return null;
    return { proto: "ICMP", src, dst, icmpType: seg[0], icmpCode: seg[1], payload: seg.subarray(4), ipVer, id: (seg[4] << 8) | seg[5] };
  }
  if (proto === 58) return { proto: "ICMPv6", src, dst, payload: seg, ipVer };
  return { proto: "IP" + proto, src, dst, payload: seg, ipVer };
}

const HID_KEYS = {
  0x04: "a", 0x05: "b", 0x06: "c", 0x07: "d", 0x08: "e", 0x09: "f", 0x0a: "g", 0x0b: "h", 0x0c: "i", 0x0d: "j",
  0x0e: "k", 0x0f: "l", 0x10: "m", 0x11: "n", 0x12: "o", 0x13: "p", 0x14: "q", 0x15: "r", 0x16: "s", 0x17: "t",
  0x18: "u", 0x19: "v", 0x1a: "w", 0x1b: "x", 0x1c: "y", 0x1d: "z",
  0x1e: "1", 0x1f: "2", 0x20: "3", 0x21: "4", 0x22: "5", 0x23: "6", 0x24: "7", 0x25: "8", 0x26: "9", 0x27: "0",
  0x28: "\n", 0x29: "[ESC]", 0x2a: "[BS]", 0x2b: "\t", 0x2c: " ", 0x2d: "-", 0x2e: "=", 0x2f: "[", 0x30: "]",
  0x31: "\\", 0x33: ";", 0x34: "'", 0x35: "`", 0x36: ",", 0x37: ".", 0x38: "/", 0x39: "[CAPS]",
};
const HID_SHIFT = {
  0x1e: "!", 0x1f: "@", 0x20: "#", 0x21: "$", 0x22: "%", 0x23: "^", 0x24: "&", 0x25: "*", 0x26: "(", 0x27: ")",
  0x2d: "_", 0x2e: "+", 0x2f: "{", 0x30: "}", 0x31: "|", 0x33: ":", 0x34: '"', 0x35: "~", 0x36: "<", 0x37: ">", 0x38: "?",
};

function decodeUsbpcap(d) {
  if (d.length < 27) return null;
  const headerLen = d[0] | (d[1] << 8);
  if (d.length < headerLen) return null;
  const endpoint = d[21];
  const transfer = d[22];
  const dataLen = d[23] | (d[24] << 8) | (d[25] << 16) | (d[26] << 24);
  const payload = d.subarray(headerLen, headerLen + dataLen);
  return { proto: "USB", endpoint, transfer, payload, src: "host", dst: "dev" + (d[19] | (d[20] << 8)), isInput: !!(endpoint & 0x80), raw: d };
}

/* ================= 流重组 ================= */
function tcpKey(d) {
  const a = `${d.src}:${d.sport}`, b = `${d.dst}:${d.dport}`;
  return a < b ? a + "|" + b : b + "|" + a;
}

export function buildStreams(packets, linktype) {
  const streams = new Map();
  const decoded = [];
  for (const pkt of packets) {
    let d = null;
    try { d = decodeFrame(pkt.data, linktype); } catch { d = null; }
    if (!d) continue;
    decoded.push({ pkt, d });
    if (d.proto !== "TCP") continue;
    const key = tcpKey(d);
    if (!streams.has(key)) streams.set(key, { key, client: d.sport > d.dport ? `${d.dst}:${d.dport}` : `${d.src}:${d.sport}`, pieces: { c2s: [], s2c: [] }, packets: [], sport: d.sport, dport: d.dport, src: d.src, dst: d.dst });
    const s = streams.get(key);
    s.packets.push({ pkt, d });
    const dir = `${d.src}:${d.sport}` === s.client ? "c2s" : "s2c";
    if (d.payload && d.payload.length) s.pieces[dir].push({ seq: d.seq, data: d.payload });
  }
  for (const s of streams.values()) {
    for (const dir of ["c2s", "s2c"]) {
      const pieces = s.pieces[dir].sort((a, b) => a.seq - b.seq);
      const parts = [];
      let base = pieces.length ? pieces[0].seq : 0;
      let expect = base;
      for (const p of pieces) {
        if (p.seq < expect) { const skip = expect - p.seq; if (skip < p.data.length) parts.push(p.data.subarray(skip)); }
        else { if (p.seq > expect) parts.push(strBytes("\n[丢包 gap " + (p.seq - expect) + "]\n")); parts.push(p.data); }
        expect = Math.max(expect, p.seq + p.data.length);
      }
      s.pieces[dir] = concatBytes(...parts);
    }
  }
  return { streams, decoded };
}

/* ================= 操作 ================= */

register({
  id: "pcap-stats",
  cat: "traffic",
  name: "流量总览 / 协议统计",
  desc: "pcap/pcapng 解析：包数、时间跨度、协议分层、Top 会话与端口、明文协议识别。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [{ key: "top", label: "Top N", type: "number", default: 12 }],
  runFile: async (bytes, p, ctx) => {
    const cap = parseCapture(bytes);
    const { decoded } = buildStreams(cap.packets, cap.linktype);
    const protoCount = new Map(), pairs = new Map(), ports = new Map();
    for (const { d } of decoded) {
      protoCount.set(d.proto, (protoCount.get(d.proto) || 0) + 1);
      if (d.src) {
        const key = `${d.src} → ${d.dst}`;
        pairs.set(key, (pairs.get(key) || 0) + 1);
        if (d.dport) ports.set(d.dport, (ports.get(d.dport) || 0) + 1);
      }
    }
    const t0 = cap.packets.length ? cap.packets[0].ts : 0;
    const t1 = cap.packets.length ? cap.packets[cap.packets.length - 1].ts : 0;
    const top = Number(p.top) || 12;
    const srt = (m) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, top);
    return {
      text: [
        `格式 ${cap.format}　链路类型 ${cap.linktype}　${ctx.name || ""}　${fmtSize(bytes.length)}`,
        `包数 ${cap.packets.length}　跨度 ${((t1 - t0) / 1000).toFixed(1)}s　${fmtTime(t0)} ~ ${fmtTime(t1)}`,
        "",
        "协议分布：",
        ...srt(protoCount).map(([k, v]) => `  ${k.padEnd(8)} ${v}`),
        "",
        "Top 会话：",
        ...srt(pairs).map(([k, v]) => `  ${k}  ${v} 包`),
        "",
        "Top 目的端口（服务推断）：",
        ...srt(ports).map(([k, v]) => `  ${k} ${PORT_HINT[k] || ""}  ${v} 包`),
        "",
        "下一步：",
        "  HTTP 明文 → 「HTTP 对象提取」；只看某个 TCP 会话 → 「TCP 流导出」",
        "  DNS 隧道 → 「DNS 查询提取」；ICMP 藏数据 → 「ICMP 载荷」；USB 键盘 → 「USB 键盘还原」",
        "  加密 WebShell（冰蝎/哥斯拉）→ 「WebShell 流量识别」拿密钥再解",
      ].join("\n"),
    };
  },
});

const PORT_HINT = {
  21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 69: "TFTP", 80: "HTTP",
  110: "POP3", 143: "IMAP", 443: "HTTPS/TLS", 445: "SMB", 1433: "MSSQL", 1521: "Oracle", 3306: "MySQL",
  3389: "RDP", 6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt", 9000: "PHP-FPM/其他", 27017: "MongoDB",
};

register({
  id: "pcap-http",
  cat: "traffic",
  name: "HTTP 对象提取",
  desc: "从 TCP 流中识别 HTTP 请求/响应，解析头与正文（gzip、chunked 自动还原），正文可逐个下载。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [
    { key: "host", label: "只看 Host 含…（空=全部）", type: "text", default: "" },
    { key: "bodyOnly", label: "只列带正文的响应", type: "bool", default: false },
  ],
  runFile: async (bytes, p) => {
    const cap = parseCapture(bytes);
    const { streams } = buildStreams(cap.packets, cap.linktype);
    const files = [], rows = [];
    for (const s of streams.values()) {
      for (const dir of ["c2s", "s2c"]) {
        const buf = s.pieces[dir];
        if (!buf.length) continue;
        const text = bytesStr(buf);
        const parts = text.split(/(?=(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) \/|HTTP\/1\.[01] )/);
        for (const part of parts) {
          const m = part.match(/^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) (\S+) HTTP\/1\.[01]/);
          const r = part.match(/^HTTP\/1\.[01] (\d{3}) ?(.*)/);
          if (!m && !r) continue;
          const headerEnd = part.indexOf("\r\n\r\n");
          const head = headerEnd >= 0 ? part.slice(0, headerEnd) : part;
          const headers = {};
          for (const line of head.split("\r\n").slice(1)) {
            const i = line.indexOf(":");
            if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
          }
          const host = headers.host || "";
          if (p.host && !host.includes(p.host)) continue;
          let body = headerEnd >= 0 ? part.slice(headerEnd + 4) : "";
          if (headers["transfer-encoding"] && /chunked/i.test(headers["transfer-encoding"])) body = dechunk(body);
          let bodyBytes = strBytes(body);
          if (headers["content-encoding"] && /gzip/i.test(headers["content-encoding"])) {
            try { bodyBytes = await gzipInflate(bodyBytes); } catch {}
          }
          if (m) {
            rows.push(`→ ${m[1]} ${m[2]}  Host: ${host}  UA: ${(headers["user-agent"] || "").slice(0, 50)}  正文 ${fmtSize(bodyBytes.length)}${/\.(php|jsp|asp|aspx)$/i.test(m[2]) ? "  ⚠ 动态脚本" : ""}`);
            if (bodyBytes.length && bodyBytes.length < 1 << 20) files.push({ name: `req_${rows.length}_${(m[2].split("?")[0].split("/").pop() || "body")}.bin`, mime: "application/octet-stream", bytes: bodyBytes });
          } else {
            const ctype = headers["content-type"] || "";
            if (p.bodyOnly && !bodyBytes.length) continue;
            const short = bodyBytes.length > 1 << 20 ? "（过大不导出）" : "";
            rows.push(`← ${r[1]} ${r[2]}  ${ctype.split(";")[0]}  ${fmtSize(bodyBytes.length)}${short}`);
            if (bodyBytes.length && bodyBytes.length < 8 << 20) {
              const ext = extFromMime(ctype, r[2]);
              files.push({ name: `resp_${rows.length}_${(r[2] || "obj").replace(/[^\w.-]/g, "_").slice(0, 28)}${ext}`, mime: ctype.split(";")[0] || "application/octet-stream", bytes: bodyBytes });
            }
          }
        }
      }
    }
    if (!rows.length) return { text: "未发现明文 HTTP。可能全是 TLS（HTTPS），或需要解密密钥。" };
    return { text: `HTTP 记录 ${rows.length} 条，导出对象 ${files.length} 个\n\n` + rows.slice(0, 400).join("\n"), files };
  },
});

function extFromMime(ct, url) {
  const m = (ct || "").split(";")[0].trim();
  const map = { "image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif", "text/html": ".html", "text/plain": ".txt", "application/json": ".json", "application/javascript": ".js", "text/css": ".css", "application/zip": ".zip", "application/pdf": ".pdf", "application/octet-stream": ".bin", "application/x-php": ".php" };
  if (map[m]) return map[m];
  const u = (url || "").split("?")[0].match(/\.([a-z0-9]{2,5})$/i);
  return u ? "." + u[1] : ".bin";
}

function dechunk(s) {
  let out = "", i = 0;
  while (i < s.length) {
    const nl = s.indexOf("\r\n", i);
    if (nl < 0) break;
    const size = parseInt(s.slice(i, nl).split(";")[0], 16);
    if (!Number.isFinite(size) || size === 0) break;
    out += s.slice(nl + 2, nl + 2 + size);
    i = nl + 2 + size + 2;
  }
  return out;
}

register({
  id: "pcap-stream",
  cat: "traffic",
  name: "TCP 流导出",
  desc: "按会话重组 TCP 双向流，导出可读文本（FTP/Telnet/Redis/自研协议里的明文都靠它）。",
  tags: ["hot"],
  kind: "file",
  params: [
    { key: "filter", label: "过滤（IP / 端口 / 关键字）", type: "text", default: "" },
    { key: "max", label: "最多导出流数", type: "number", default: 8 },
    { key: "maxBytes", label: "单流最大字节", type: "number", default: 200000 },
  ],
  runFile: async (bytes, p) => {
    const cap = parseCapture(bytes);
    const { streams } = buildStreams(cap.packets, cap.linktype);
    const list = [...streams.values()].filter((s) => {
      if (!p.filter) return true;
      const f = p.filter.toLowerCase();
      return s.key.toLowerCase().includes(f) || bytesStr(s.pieces.c2s.subarray(0, 4096)).toLowerCase().includes(f) || bytesStr(s.pieces.s2c.subarray(0, 4096)).toLowerCase().includes(f);
    }).sort((a, b) => (b.pieces.c2s.length + b.pieces.s2c.length) - (a.pieces.c2s.length + a.pieces.s2c.length));
    const rows = [], files = [];
    const max = Number(p.max) || 8;
    for (const s of list.slice(0, max)) {
      const maxBytes = Number(p.maxBytes) || 200000;
      const c = s.pieces.c2s.subarray(0, maxBytes), sv = s.pieces.s2c.subarray(0, maxBytes);
      const show = (b) => {
        if (!b.length) return "(空)";
        const t = bytesStr(b);
        if (printableRatio(b) > 0.8) return t.slice(0, 3000);
        return hexOf(b.subarray(0, 256)) + `… (${b.length} 字节二进制)`;
      };
      rows.push(`══ ${s.key}  ${s.packets.length} 包  c2s ${fmtSize(c.length)} / s2c ${fmtSize(sv.length)}\n[客户端→服务端]\n${show(c)}\n[服务端→客户端]\n${show(sv)}`);
      files.push({ name: `stream_${s.client.replace(/[:.]/g, "_")}_c2s.bin`, mime: "application/octet-stream", bytes: s.pieces.c2s });
      files.push({ name: `stream_${s.client.replace(/[:.]/g, "_")}_s2c.bin`, mime: "application/octet-stream", bytes: s.pieces.s2c });
    }
    if (!rows.length) return { text: "没有匹配的 TCP 流（可能是 UDP，或过滤条件太严）。" };
    return { text: `共 ${list.length} 条 TCP 流，展示 ${Math.min(list.length, max)} 条\n\n` + rows.join("\n\n"), files };
  },
});

register({
  id: "pcap-dns",
  cat: "traffic",
  name: "DNS 查询提取",
  desc: "列出所有 DNS 查询/应答（含 TXT、子域名长串），DNS 隧道外传数据的第一落点。",
  tags: ["forensic", "hot"],
  kind: "file",
  params: [{ key: "txt", label: "只显示 TXT / 超长子域", type: "bool", default: false }],
  runFile: async (bytes, p) => {
    const cap = parseCapture(bytes);
    const { decoded } = buildStreams(cap.packets, cap.linktype);
    const rows = [];
    for (const { d } of decoded) {
      if (d.proto !== "UDP" || !(d.sport === 53 || d.dport === 53)) continue;
      const q = parseDns(d.payload);
      if (!q) continue;
      if (p.txt && !(q.type === 16 || q.name.length > 40)) continue;
      rows.push(`${q.isResponse ? "←" : "→"} ${q.name}  type=${q.typeName}  ${q.txt ? "TXT: " + q.txt : ""}`);
    }
    if (!rows.length) return { text: "未发现 DNS 流量（或非 53 端口）。" };
    return { text: `DNS 记录 ${rows.length} 条（前 300）\n\n` + rows.slice(0, 300).join("\n") + (rows.length > 300 ? `\n… 省略 ${rows.length - 300}` : "") };
  },
});

function parseDns(payload) {
  if (!payload || payload.length < 12) return null;
  const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const flags = dv.getUint16(2);
  const isResponse = !!(flags & 0x8000);
  const qd = dv.getUint16(4), an = dv.getUint16(6);
  let off = 12;
  const labels = [];
  while (off < payload.length) {
    const len = payload[off];
    if ((len & 0xc0) === 0xc0) { off += 2; break; }
    if (len === 0) { off++; break; }
    labels.push(bytesStr(payload.subarray(off + 1, off + 1 + len)));
    off += len + 1;
  }
  const name = labels.join(".");
  const type = qd ? (payload[off] << 8) | payload[off + 1] : 0;
  off += 4;
  const typeName = { 1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT", 12: "PTR", 6: "SOA" }[type] || type;
  let txt = "";
  if (isResponse && an && type === 16) {
    // 简单的 TXT 提取：找答案段里的字符串
    const rest = bytesStr(payload.subarray(off));
    const m = rest.match(/[\x20-\x7e]{6,}/g);
    if (m) txt = m.join(" | ").slice(0, 300);
  }
  return { name, type, typeName, isResponse, txt };
}

register({
  id: "pcap-icmp",
  cat: "protocol",
  name: "ICMP 载荷 / 隧道",
  desc: "拼接 ICMP echo 载荷（含 code 字段），按顺序还原被隧道外传的字节与文件头。",
  tags: ["forensic", "hot"],
  kind: "file",
  params: [
    { key: "field", label: "取哪部分", type: "select", default: "payload", options: [
      { value: "payload", label: "完整载荷" }, { value: "code", label: "仅 code 字节" }, { value: "first", label: "载荷前 1 字节" },
      { value: "last", label: "载荷后 1 字节" },
    ] },
  ],
  runFile: async (bytes, p, ctx) => {
    const cap = parseCapture(bytes);
    const { decoded } = buildStreams(cap.packets, cap.linktype);
    const chunks = [];
    for (const { d } of decoded) {
      if (d.proto !== "ICMP" || !d.payload) continue;
      let part;
      if (p.field === "code") part = Uint8Array.from([d.icmpCode & 255]);
      else if (p.field === "first") part = d.payload.subarray(0, 1);
      else if (p.field === "last") part = d.payload.subarray(d.payload.length - 1);
      else part = d.payload;
      if (part.length) chunks.push(part);
    }
    const all = concatBytes(...chunks);
    const txt = bytesStr(all);
    return {
      text: `ICMP 包 ${chunks.length} 个，拼出 ${all.length} 字节\n文件头：${hexOf(all.subarray(0, 8))}（${looksLikeText(txt) ? "像文本" : "像二进制"}）\n\n` +
        (looksLikeText(txt) ? txt.slice(0, 3000) : hexOf(all.subarray(0, 512))),
      files: [{ name: "icmp_payload.bin", mime: "application/octet-stream", bytes: all }],
    };
  },
});

register({
  id: "pcap-usb",
  cat: "protocol",
  name: "USB HID 键盘还原",
  desc: "解析 USBPcap 中断传输里的 8 字节 HID 报告，把键码还原成输入的字符串（USB 流量题标配）。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [
    { key: "usbpcap", label: "USBPcap 头（自动检测失败时勾选）", type: "bool", default: true },
    { key: "repeat", label: "保留重复按键", type: "bool", default: false },
  ],
  runFile: async (bytes, p) => {
    const cap = parseCapture(bytes);
    let reports = [];
    if (cap.linktype === 249) {
      for (const pkt of cap.packets) {
        const d = decodeUsbpcap(pkt.data);
        if (!d || d.transfer !== 2 || !d.isInput || d.payload.length < 8) continue;
        reports.push({ data: d.payload, ts: pkt.ts });
      }
    } else if (cap.linktype === 220) {
      // usbmon：退化找 8 字节且首字节像修饰键、后 2..7 为键码的报告
      for (const pkt of cap.packets) {
        for (let off = 0; off + 8 <= pkt.data.length; off++) {
          const b = pkt.data.subarray(off, off + 8);
          if (b[0] <= 0x0f && b[1] === 0 && b.slice(2).every((k) => k === 0 || (k >= 4 && k <= 0x65))) {
            if (b[2] || b[3] || b[4] || b[5] || b[6] || b[7]) reports.push({ data: b, ts: pkt.ts });
            break;
          }
        }
      }
    }
    // 以太网 / 其它链路类型里没有 HID 报告，不能按字节碰运气，否则会把 IP 头当成按键
    if (!reports.length) return { text: `未提取到 HID 键盘报告（链路类型 ${cap.linktype}）。\nUSBPcap 抓包应为链路类型 249，usbmon 为 220；以太网 pcap 里没有 HID 报告，别在这上面耗时间。` };
    let out = "", lastKey = 0;
    for (const r of reports) {
      const mod = r.data[0];
      const shift = !!(mod & 0x22);
      const keys = [r.data[2], r.data[3], r.data[4], r.data[5], r.data[6], r.data[7]].filter((k) => k >= 4);
      if (!keys.length) { lastKey = 0; continue; }
      for (const k of keys) {
        if (!p.repeat && k === lastKey) continue;
        const ch = (shift && HID_SHIFT[k]) || HID_KEYS[k] || `[${k.toString(16)}]`;
        out += ch;
        lastKey = k;
      }
    }
    return { text: `HID 报告 ${reports.length} 个\n\n[还原输入]\n${out.replace(/\n/g, "\\n")}\n\n[原样]\n${out}` };
  },
});

register({
  id: "pcap-webshell",
  cat: "traffic",
  name: "WebShell 流量识别",
  desc: "识别 蚁剑/冰蝎/哥斯拉 流量特征：冰蝎 AES 协商、哥斯拉 payload 结构、蚁剑 base64 参数，给出解密切入点。",
  tags: ["forensic", "hot"],
  kind: "file",
  runFile: async (bytes, p) => {
    const cap = parseCapture(bytes);
    const { streams } = buildStreams(cap.packets, cap.linktype);
    const hits = [];
    for (const s of streams.values()) {
      for (const dir of ["c2s", "s2c"]) {
        const buf = s.pieces[dir];
        if (!buf.length) continue;
        const t = bytesStr(buf.subarray(0, 65536));
        const marks = [];
        if (/pass=|z0=|z1=|z2=|key=|session/i.test(t) && /(POST|GET) \//.test(t)) marks.push("疑似冰蝎/哥斯拉参数（pass/z0/key）");
        if (/eval\(|base64_decode|assert|system\(|shell_exec|passthru/i.test(t)) marks.push("明文 webshell 函数名");
        if (/X-Forwarded-For:.*\n.*(POST|GET)/i.test(t)) marks.push("带 XFF 的动态请求");
        if (/Content-Type: application\/octet-stream/i.test(t) && s.key.match(/:(80|8080|443)$/)) marks.push("octet-stream 上传/回包（冰蝎 AES 常见）");
        if (/"cmd"|"method"|"payload"/.test(t)) marks.push("JSON 结构（蚁剑/自定义）");
        if (marks.length) hits.push(`${s.key}  [${dir}]\n  · ` + marks.join("\n  · ") + `\n  前 200 字节：${t.slice(0, 200).replace(/[^\x20-\x7e]/g, "·")}`);
      }
    }
    const guide = [
      "", "解密切入点：",
      "1) 冰蝎 v2/v3：密钥 = md5(pass) 前 16 字节；AES/ECB + base64；v4 走 RSA 协商后再 AES。",
      "2) 哥斯拉：AES 密钥 = md5(pass+key)，payload = base64(AES(明文))，明文形如 methodName(\"参数\",\"值\")。",
      "3) 蚁剑：默认 php base64 参数（如 z0=base64(…)，@ini_set('display_errors','0') 开头）。",
      "4) 拿到明文后，把提取的 POST body 丢进「Base64 解码」+「AES 解密」组合（本工具无 AES 操作，请用 CyberChef）。",
      "5) 明文里常见 $_POST['cmd'] / system('whoami') → 直接看命令与回显，flag 常在回显里。",
    ];
    return { text: (hits.length ? `发现 ${hits.length} 处特征：\n\n` + hits.slice(0, 60).join("\n\n") : "未命中常见 WebShell 明文特征（大概率被加密，按下面流程解）") + "\n" + guide.join("\n") };
  },
});

register({
  id: "pcap-strings",
  cat: "traffic",
  name: "全流量字符串扫描",
  desc: "遍历所有包载荷提取可打印串（ASCII/UTF-16），按关键字过滤 flag/密码/路径。",
  kind: "file",
  params: [
    { key: "kw", label: "过滤（正则）", type: "text", default: "flag|pass|key|ctf|admin|token" },
    { key: "min", label: "最短长度", type: "number", default: 5 },
  ],
  runFile: async (bytes, p) => {
    const cap = parseCapture(bytes);
    const { decoded } = buildStreams(cap.packets, cap.linktype);
    const re = (() => { try { return new RegExp(p.kw, "i"); } catch { return null; } })();
    const min = Number(p.min) || 5;
    const found = [];
    for (const { pkt, d } of decoded) {
      const payloads = [d.payload, d.raw].filter(Boolean);
      for (const pl of payloads) {
        let cur = "";
        for (let i = 0; i < pl.length; i++) {
          const b = pl[i];
          if (b >= 32 && b < 127) cur += String.fromCharCode(b);
          else { if (cur.length >= min && (!re || re.test(cur))) found.push(`#${pkt.index} ${cur}`); cur = ""; }
        }
        if (cur.length >= min && (!re || re.test(cur))) found.push(`#${pkt.index} ${cur}`);
      }
    }
    const uniq = [...new Set(found)];
    return { text: uniq.length ? `命中 ${uniq.length} 条（去重）：\n\n` + uniq.slice(0, 300).join("\n") : "无命中，试试放宽关键字或缩短最小长度。" };
  },
});
