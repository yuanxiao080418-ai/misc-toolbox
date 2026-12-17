/*
 * traffic2.js — 流量分析增强：主机画像、对象导出（字节级 HTTP/TFTP/FTP-DATA）、TLS 指纹与证书、
 *               明文协议凭据（FTP/SMTP/POP3/IMAP/Telnet/Redis）、DNS 隧道还原、隐蔽信道扫描、
 *               扫描/爆破识别、USB 鼠标轨迹、一把梭。
 *
 * 与 traffic.js 的分工：traffic.js 负责「单点深挖」（统计、HTTP 文本、DNS、ICMP、USB、WebShell），
 * 本文件负责「结构化取证」：字节级解析（不破坏二进制）、协议指纹、攻击行为判定。
 */
import { register, getOp } from "./registry.js";
import { parseCapture, buildStreams } from "./traffic.js";
import {
  bytesStr, hexOf, fmtSize, fmtTime, concatBytes, strBytes,
  md5, shannonEntropy, printableRatio, gzipInflate,
} from "./util.js";

const PORT_HINT = {
  20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 69: "TFTP",
  80: "HTTP", 110: "POP3", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP-sub",
  993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP", 6379: "Redis",
  8080: "HTTP-alt", 8443: "HTTPS-alt", 27017: "MongoDB",
};

const u8 = (n) => (n < 0 ? n + 256 : n);
const i8 = (n) => (n > 127 ? n - 256 : n);
const ascii = (b) => {
  let s = "";
  for (let i = 0; i < b.length; i++) { const c = b[i]; s += c >= 32 && c < 127 ? String.fromCharCode(c) : c === 10 || c === 13 || c === 9 ? String.fromCharCode(c) : "·"; }
  return s;
};
const findSeq = (buf, seq, from = 0) => {
  outer: for (let i = from; i + seq.length <= buf.length; i++) {
    for (let j = 0; j < seq.length; j++) if (buf[i + j] !== seq[j]) continue outer;
    return i;
  }
  return -1;
};

/* ================= 字节级 HTTP 解析 ================= */
function readLine(buf, off) {
  let i = off;
  while (i < buf.length && buf[i] !== 10) i++;
  const end = i;
  let s = buf.subarray(off, end);
  if (s.length && s[s.length - 1] === 13) s = s.subarray(0, s.length - 1);
  return { text: bytesStr(s), next: i + 1 };
}

function parseHead(headText) {
  const lines = headText.split("\r\n");
  const h = {};
  for (const line of lines.slice(1)) {
    const i = line.indexOf(":");
    if (i > 0) h[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
  }
  return h;
}

const REQ_RE = /^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|TRACE|CONNECT) (\S+) (HTTP\/\d\.\d)$/;
const RES_RE = /^(HTTP\/\d\.\d) (\d{3})(?: (.*))?$/;

/** 从单向字节流里切出 HTTP 消息，正文按 Content-Length / chunked 切片，保证二进制不被破坏 */
export function httpMessages(buf) {
  const out = [];
  let off = 0;
  let guard = 0;
  while (off < buf.length && guard++ < 4000) {
    // 找下一个头部结束位置
    let headEnd = findSeq(buf, [13, 10, 13, 10], off);
    let sep = 4;
    if (headEnd < 0) { headEnd = findSeq(buf, [10, 10], off); sep = 2; }
    if (headEnd < 0) break;
    const headText = bytesStr(buf.subarray(off, headEnd));
    const firstLine = headText.split(/\r?\n/)[0] || "";
    const isReq = REQ_RE.test(firstLine);
    const isRes = RES_RE.test(firstLine);
    if (!isReq && !isRes) { off = headEnd + sep; continue; }
    const head = parseHead(headText.replace(/\n/g, "\r\n").replace(/\r\r/g, "\r"));
    let bodyOff = headEnd + sep;
    let bodyEnd = bodyOff;
    if (/chunked/i.test(head["transfer-encoding"] || "")) {
      let o = bodyOff;
      const parts = [];
      let g2 = 0;
      while (o < buf.length && g2++ < 5000) {
        const { text: szLine, next } = readLine(buf, o);
        const sz = parseInt(szLine.split(";")[0].trim(), 16);
        o = next;
        if (!Number.isFinite(sz) || sz < 0) break;
        if (sz === 0) {
          // 吃掉 trailer
          let t = o;
          while (t < buf.length) {
            const L = readLine(buf, t);
            t = L.next;
            if (!L.text) break;
          }
          o = t;
          break;
        }
        parts.push(buf.subarray(o, Math.min(o + sz, buf.length)));
        o += sz;
        const crlf = readLine(buf, o);
        o = crlf.next;
      }
      bodyEnd = o;
      out.push({
        kind: isReq ? "req" : "res",
        first: firstLine,
        method: isReq ? firstLine.split(" ")[0] : "",
        path: isReq ? firstLine.split(" ")[1] : "",
        status: isRes ? Number(firstLine.split(" ")[1]) : 0,
        headers: head,
        body: concatBytes(...parts),
        offset: off,
      });
      off = bodyEnd;
      continue;
    }
    const clHeader = head["content-length"];
    const cl = parseInt(clHeader || "0", 10);
    if (clHeader !== undefined && Number.isFinite(cl) && cl >= 0) bodyEnd = Math.min(bodyOff + cl, buf.length);
    else if (!isReq) bodyEnd = buf.length; // 无长度响应当作到流尾
    out.push({
      kind: isReq ? "req" : "res",
      first: firstLine,
      method: isReq ? firstLine.split(" ")[0] : "",
      path: isReq ? firstLine.split(" ")[1] : "",
      status: isRes ? Number(firstLine.split(" ")[1]) : 0,
      headers: head,
      body: buf.subarray(bodyOff, bodyEnd),
      offset: off,
    });
    off = bodyEnd;
  }
  return out;
}

const MAGIC_EXT = [
  [[0x89, 0x50, 0x4e, 0x47], ".png", "image/png"],
  [[0xff, 0xd8, 0xff], ".jpg", "image/jpeg"],
  [[0x47, 0x49, 0x46, 0x38], ".gif", "image/gif"],
  [[0x50, 0x4b, 0x03, 0x04], ".zip", "application/zip"],
  [[0x1f, 0x8b], ".gz", "application/gzip"],
  [[0x25, 0x50, 0x44, 0x46], ".pdf", "application/pdf"],
  [[0x7f, 0x45, 0x4c, 0x46], ".elf", "application/x-elf"],
  [[0x4d, 0x5a], ".exe", "application/x-pe"],
  [[0x52, 0x61, 0x72, 0x21], ".rar", "application/vnd.rar"],
  [[0x42, 0x4d], ".bmp", "image/bmp"],
  [[0x00, 0x00, 0x01, 0x00], ".ico", "image/x-icon"],
];

function sniff(b) {
  for (const [sig, ext, mime] of MAGIC_EXT) {
    if (b.length >= sig.length && sig.every((x, i) => b[i] === x)) return { ext, mime };
  }
  if (b.length > 4 && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(ascii(b.subarray(0, Math.min(512, b.length))))) return { ext: ".txt", mime: "text/plain" };
  return { ext: ".bin", mime: "application/octet-stream" };
}

/* ================= 1. 主机画像 / 会话矩阵 ================= */
register({
  id: "pcap-hosts",
  cat: "traffic",
  name: "主机画像 / 会话矩阵",
  desc: "按 IP 聚合收发量、端口集合、对端数、TCP 标志分布，推断谁是服务器/客户端/扫描源，输出会话表。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [{ key: "top", label: "Top N", type: "number", default: 15 }],
  runFile: async (bytes, p) => {
    const cap = parseCapture(bytes);
    const { decoded } = buildStreams(cap.packets, cap.linktype);
    const hosts = new Map();
    const sessions = new Map();
    const get = (ip) => {
      if (!hosts.has(ip)) hosts.set(ip, { ip, pkts: 0, bytes: 0, sport: new Set(), dport: new Set(), peers: new Set(), syn: 0, rst: 0, fin: 0, first: Infinity, last: 0 });
      return hosts.get(ip);
    };
    for (const { pkt, d } of decoded) {
      if (!d || !d.src) continue;
      const len = pkt.origLen || pkt.data.length;
      for (const [ip, sp, dp] of [[d.src, d.sport, d.dport], [d.dst, d.dport, d.sport]]) {
        if (!ip) continue;
        const h = get(ip);
        h.pkts++; h.bytes += len;
        h.first = Math.min(h.first, pkt.ts); h.last = Math.max(h.last, pkt.ts);
        if (sp) h.sport.add(sp);
        if (dp) h.dport.add(dp);
        if (d.dst && d.dst !== ip) h.peers.add(d.dst);
        if (d.proto === "TCP" && ip === d.src) {
          if (d.flags & 0x02 && !(d.flags & 0x10)) h.syn++;
          if (d.flags & 0x04) h.rst++;
          if (d.flags & 0x01) h.fin++;
        }
      }
      if (d.dst && d.proto) {
        const a = `${d.src}:${d.sport || 0}`, b = `${d.dst}:${d.dport || 0}`;
        const key = a < b ? a + "|" + b : b + "|" + a;
        if (!sessions.has(key)) sessions.set(key, { key, a, b, proto: d.proto, pkts: 0, bytes: 0, sport: d.sport, dport: d.dport });
        const s = sessions.get(key);
        s.pkts++; s.bytes += len;
      }
    }
    const top = Number(p.top) || 15;
    const list = [...hosts.values()].sort((a, b) => b.bytes - a.bytes);
    const role = (h) => {
      if (h.syn >= 20 && h.dport.size >= 12) return "扫描源";
      const lowPorts = [...h.dport].filter((x) => x < 1024).length;
      if (h.dport.size >= 8 && h.peers.size <= 3 && lowPorts >= h.dport.size * 0.5 && [...h.sport].filter((x) => PORT_HINT[x]).length === 0) return "扫描源?";
      const sPorts = [...h.sport].filter((x) => PORT_HINT[x]);
      const dPorts = [...h.dport].filter((x) => PORT_HINT[x]);
      if (sPorts.length && !dPorts.length) return "服务端(" + sPorts.slice(0, 3).map((x) => PORT_HINT[x]).join("/") + ")";
      if (dPorts.length && !sPorts.length) return "客户端";
      if (sPorts.length && dPorts.length) return "双角色(" + dPorts.slice(0, 2).map((x) => PORT_HINT[x]).join("/") + ")";
      if (h.rst > 5 && h.syn === 0) return "被拒连接";
      return "客户端";
    };
    const rows = list.slice(0, top).map((h) => [
      h.ip.padEnd(16),
      String(h.pkts).padStart(6),
      fmtSize(h.bytes).padStart(9),
      `${h.sport.size}/${h.dport.size}`.padStart(9),
      String(h.peers.size).padStart(4),
      `SYN ${h.syn} RST ${h.rst}`.padEnd(14),
      role(h),
    ].join(" "));
    const sess = [...sessions.values()].sort((a, b) => b.bytes - a.bytes).slice(0, top);
    return {
      text: [
        `主机 ${hosts.size} 个　会话 ${sessions.size} 条　${cap.format}/${cap.linktype}　${fmtSize(bytes.length)}`,
        "",
        "IP               包数      字节    端口S/D 对端  标志            角色",
        "─".repeat(96),
        ...rows,
        "",
        "Top 会话（按字节）：",
        ...sess.map((s) => `  ${s.a} ↔ ${s.b}  ${s.proto}  ${s.pkts} 包  ${fmtSize(s.bytes)}${s.dport && PORT_HINT[s.dport] ? "  " + PORT_HINT[s.dport] : ""}`),
        "",
        "判读：SYN 多 + 目的端口多 = 端口扫描；同端口被多个源连接 = 口令爆破；",
        "      服务端侧会看到大量随机高位源端口连同一个 dport。",
      ].join("\n"),
    };
  },
});

/* ================= 2. 字节级对象导出 ================= */
register({
  id: "pcap-objects",
  cat: "traffic",
  name: "传输对象导出（字节级）",
  desc: "按字节切片导出 HTTP 正文（含 chunked/gzip 还原，二进制不损坏）、TFTP DATA 块、FTP-DATA，按魔数命名扩展名。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [
    { key: "min", label: "最小字节（过滤小对象）", type: "number", default: 200 },
    { key: "max", label: "最多导出个数", type: "number", default: 40 },
    { key: "owners", label: "只导出这些扩展名（如 png,zip，空=全部）", type: "text", default: "" },
  ],
  runFile: async (bytes, p, ctx) => {
    const cap = parseCapture(bytes);
    const { streams, decoded } = buildStreams(cap.packets, cap.linktype);
    const files = [];
    const rows = [];
    const min = Number(p.min) || 0;
    const maxN = Number(p.max) || 40;
    const only = String(p.owners || "").split(",").map((s) => s.trim().replace(/^\./, "").toLowerCase()).filter(Boolean);
    const pushObj = (src, body, hint = "", extra = {}) => {
      if (!body || body.length < min) return;
      const sn = sniff(body);
      const ext = sn.ext.replace(".", "");
      if (only.length && !only.includes(ext)) return;
      if (files.length >= maxN) return;
      const name = `${src}_${files.length + 1}${sn.ext}`;
      files.push({ name, mime: sn.mime, bytes: body });
      rows.push(`  ${fmtSize(body.length).padStart(9)}  ${sn.ext.padEnd(5)} ${printableRatio(body) > 0.9 ? "文本" : "二进制"}  ${name}  ${hint}`);
      void extra;
    };

    // HTTP
    let httpCount = 0;
    for (const s of streams.values()) {
      for (const dir of ["c2s", "s2c"]) {
        const buf = s.pieces[dir];
        if (!buf.length || buf.length < 16) continue;
        if (!/^[\s\S]{0,40}(HTTP\/\d|GET |POST |HEAD |PUT )/.test(bytesStr(buf.subarray(0, 64)))) continue;
        const msgs = httpMessages(buf);
        httpCount += msgs.length;
        for (const m of msgs) {
          if (m.kind !== "res" || !m.body.length) continue;
          const ct = (m.headers["content-type"] || "").split(";")[0];
          let body = m.body;
          if (/gzip/i.test(m.headers["content-encoding"] || "")) {
            // 浏览器端有 DecompressionStream，直接交给它
            try {
              const ds = new DecompressionStream("gzip");
              const ab = await new Response(new Blob([body]).stream().pipeThrough(ds)).arrayBuffer();
              body = new Uint8Array(ab);
            } catch { /* 保持原样 */ }
          }
          pushObj(`http${m.status}`, body, `${m.status} ${ct} ${s.key}`);
        }
      }
    }

    // TFTP：按 (方向, 端口) 分组，块号排序
    const tftp = new Map();
    for (const { d } of decoded) {
      if (d.proto !== "UDP" || !d.payload || d.payload.length < 4) continue;
      const op = (d.payload[0] << 8) | d.payload[1];
      if (op !== 3) continue;
      const block = (d.payload[2] << 8) | d.payload[3];
      const key = `${d.src}:${d.sport}>${d.dst}:${d.dport}`;
      if (!tftp.has(key)) tftp.set(key, []);
      tftp.get(key).push({ block, data: d.payload.subarray(4) });
    }
    for (const [key, blocks] of tftp) {
      blocks.sort((a, b) => a.block - b.block);
      const body = concatBytes(...blocks.map((b) => b.data));
      pushObj("tftp", body, `${blocks.length} 块  ${key}`);
    }

    // FTP-DATA（主动模式 20 端口）
    for (const s of streams.values()) {
      if (s.dport !== 20 && s.sport !== 20) continue;
      const buf = concatBytes(s.pieces.c2s, s.pieces.s2c);
      if (!buf.length) continue;
      pushObj("ftpdata", buf, `FTP-DATA ${s.key}`);
    }

    if (!files.length) {
      return {
        text: [
          `未导出对象（HTTP 消息 ${httpCount} 条，TFTP 流 ${tftp.size} 条）。`,
          `可能原因：全是 TLS；或对象都小于 ${fmtSize(min)}。把「最小字节」调小再试。`,
          "若确认有 HTTPS，用「TLS 指纹与证书」看 SNI / 证书，或提供 SSLKEYLOGFILE 才能解密。",
        ].join("\n"),
      };
    }
    return {
      text: [`导出对象 ${files.length} 个（HTTP 消息 ${httpCount} 条，TFTP 流 ${tftp.size} 条）`, "", ...rows].join("\n"),
      files,
    };
  },
});

/* ================= 3. TLS 指纹与证书 ================= */
function readTlv(buf, off) {
  if (off + 2 > buf.length) return null;
  let tag = buf[off], len = buf[off + 1], p = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4 || p + n > buf.length) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | buf[p + i];
    p += n;
  }
  if (p + len > buf.length) return null;
  return { tag, len, start: p, end: p + len };
}

function derChildren(buf, tlv) {
  const out = [];
  let o = tlv.start;
  while (o < tlv.end) {
    const t = readTlv(buf, o);
    if (!t) break;
    out.push(t);
    o = t.end;
  }
  return out;
}

function certInfo(der) {
  const info = { cn: "", o: "", notBefore: "", notAfter: "", san: [] };
  const root = readTlv(der, 0);
  if (!root) return info;
  const kids = derChildren(der, root);
  const tbs = kids[0];
  if (!tbs) return info;
  const fields = derChildren(der, tbs);
  // validity = SEQUENCE 含两个时间
  for (const f of fields) {
    if (f.tag === 0x30) {
      const sub = derChildren(der, f);
      const times = sub.filter((x) => x.tag === 0x17 || x.tag === 0x18);
      if (times.length === 2) {
        info.notBefore = bytesStr(der.subarray(times[0].start, times[0].end));
        info.notAfter = bytesStr(der.subarray(times[1].start, times[1].end));
      }
    }
  }
  // subject 里找 CN：遍历所有 SET → SEQUENCE(OID,value)
  const walk = (tlv, depth) => {
    if (depth > 6) return;
    for (const c of derChildren(der, tlv)) {
      if (c.tag === 0x31) {
        for (const atv of derChildren(der, c)) {
          const kv = derChildren(der, atv);
          if (kv.length >= 2 && kv[0].tag === 0x06) {
            const oid = [...der.subarray(kv[0].start, kv[0].end)].map((x) => x.toString(16).padStart(2, "0")).join("");
            const val = bytesStr(der.subarray(kv[1].start, kv[1].end));
            if (oid === "550403" && !info.cn) info.cn = val;
            if (oid === "55040a" && !info.o) info.o = val;
          }
        }
      } else if (c.tag === 0x30 || c.tag === 0xa0 || c.tag === 0xa3) walk(c, depth + 1);
    }
  };
  walk(tbs, 0);
  // SAN：tag 0x82 的 dNSName
  const sanScan = (tlv, depth) => {
    if (depth > 6) return;
    for (const c of derChildren(der, tlv)) {
      if (c.tag === 0x82) {
        const s = bytesStr(der.subarray(c.start, c.end));
        if (/^[a-z0-9.*-]+\.[a-z]{2,}$/i.test(s)) info.san.push(s);
      }
      if (c.tag === 0x30 || c.tag === 0xa0 || c.tag === 0xa3) sanScan(c, depth + 1);
    }
  };
  sanScan(root, 0);
  return info;
}

function u16(b, o) { return (b[o] << 8) | b[o + 1]; }
function u24(b, o) { return (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]; }

function parseTlsStream(buf) {
  const res = { client: null, server: null, certs: [] };
  let off = 0, guard = 0;
  while (off + 5 <= buf.length && guard++ < 2000) {
    const type = buf[off];
    const len = u16(buf, off + 3);
    if (off + 5 + len > buf.length) break;
    const body = buf.subarray(off + 5, off + 5 + len);
    if (type === 22) {
      let h = 0;
      while (h + 4 <= body.length) {
        const ht = body[h];
        const hl = u24(body, h + 1);
        const hb = body.subarray(h + 4, h + 4 + hl);
        if (ht === 1 && hb.length > 40) {
          let q = 34;
          const sidLen = hb[q]; q += 1 + sidLen;
          const csLen = u16(hb, q); q += 2;
          const ciphers = [];
          for (let i = 0; i < csLen; i += 2) ciphers.push(u16(hb, q + i));
          q += csLen;
          const compLen = hb[q]; q += 1 + compLen;
          const extLen = q + 2 <= hb.length ? u16(hb, q) : 0;
          q += 2;
          const exts = [];
          let sni = "", alpn = [];
          const end = Math.min(q + extLen, hb.length);
          while (q + 4 <= end) {
            const et = u16(hb, q), el = u16(hb, q + 2);
            const eb = hb.subarray(q + 4, q + 4 + el);
            exts.push(et);
            if (et === 0 && eb.length > 5) {
              const nlen = u16(eb, 3);
              sni = bytesStr(eb.subarray(5, 5 + nlen));
            }
            if (et === 16 && eb.length > 3) {
              let a = 2;
              while (a + 1 < eb.length) { const L = eb[a]; alpn.push(bytesStr(eb.subarray(a + 1, a + 1 + L))); a += 1 + L; }
            }
            q += 4 + el;
          }
          const ja3 = `769,${ciphers.join("-")},${exts.join("-")}`;
          res.client = { sni, alpn, ciphers, exts, ja3md5: md5(strBytes(ja3)).toString(16) };
        } else if (ht === 2 && hb.length > 38) {
          let q = 34;
          const sidLen = hb[q]; q += 1 + sidLen;
          const cipher = u16(hb, q);
          res.server = { cipher: "0x" + cipher.toString(16).padStart(4, "0"), ver: "0x" + u16(hb, 0).toString(16) };
        } else if (ht === 11 && hb.length > 10) {
          const total = u24(hb, 0);
          let c = 3;
          const stop = Math.min(3 + total, hb.length);
          let g3 = 0;
          while (c + 3 <= stop && g3++ < 20) {
            const cl = u24(hb, c);
            const der = hb.subarray(c + 3, c + 3 + cl);
            if (der.length > 10) res.certs.push(certInfo(der));
            c += 3 + cl;
          }
        }
        if (hl <= 0) break;
        h += 4 + hl;
      }
    }
    off += 5 + len;
  }
  return res;
}

register({
  id: "pcap-tls",
  cat: "traffic",
  name: "TLS 指纹与证书",
  desc: "解析 ClientHello 的 SNI/ALPN/密码套件并算 JA3-MD5，解析 ServerHello 套件与证书 CN/SAN/有效期（无需密钥）。",
  tags: ["forensic", "hot"],
  kind: "file",
  params: [{ key: "full", label: "显示全部密码套件编号", type: "bool", default: false }],
  runFile: async (bytes, p) => {
    const cap = parseCapture(bytes);
    const { streams } = buildStreams(cap.packets, cap.linktype);
    const rows = [];
    const sniSet = new Set();
    for (const s of streams.values()) {
      const buf = concatBytes(s.pieces.c2s, s.pieces.s2c);
      if (buf.length < 6) continue;
      const hasTls = (() => {
        for (let i = 0; i + 5 < Math.min(buf.length, 4096); i++) {
          if (buf[i] === 22 && buf[i + 1] === 3 && buf[i + 2] <= 4) return true;
        }
        return false;
      })();
      if (!hasTls) continue;
      const t = parseTlsStream(buf);
      if (!t.client && !t.server && !t.certs.length) continue;
      const lines = [`══ ${s.key}`];
      if (t.client) {
        const sn = t.client.sni || "(无 SNI)";
        sniSet.add(sn);
        lines.push(`  ClientHello  SNI=${sn}  ALPN=${t.client.alpn.join(",") || "-"}  JA3-MD5=${t.client.ja3md5}`);
        if (p.full) lines.push(`  套件(${t.client.ciphers.length})：${t.client.ciphers.map((c) => c.toString(16)).join(" ")}`);
      }
      if (t.server) lines.push(`  ServerHello  ${t.server.ver}  cipher=${t.server.cipher}`);
      for (const c of t.certs) {
        lines.push(`  证书  CN=${c.cn || "?"}  O=${c.o || "?"}  有效期 ${c.notBefore} ~ ${c.notAfter}`);
        if (c.san.length) lines.push(`        SAN: ${c.san.slice(0, 12).join(", ")}${c.san.length > 12 ? " …" : ""}`);
      }
      rows.push(lines.join("\n"));
    }
    if (!rows.length) return { text: "未发现 TLS 握手（可能不是 443，或抓包不含握手阶段）。" };
    return {
      text: [
        `TLS 会话 ${rows.length} 条　SNI ${sniSet.size} 个：${[...sniSet].slice(0, 8).join(", ")}`,
        "",
        ...rows.slice(0, 40),
        "",
        "用法：",
        "  · SNI/证书 CN 是 DNS 隧道、C2 域名、恶意软件回连的第一手证据（比 DNS 日志更隐蔽）。",
        "  · JA3-MD5 相同 → 同一客户端栈（同一工具/同一木马家族）；制造样本比对时用它聚类。",
        "  · 有 SSLKEYLOGFILE 才能解密正文，本工具不做解密，只做元数据取证。",
      ].join("\n"),
    };
  },
});

/* ================= 4. 明文协议凭据 ================= */
register({
  id: "pcap-plaintext",
  cat: "protocol",
  name: "明文协议凭据（FTP/SMTP/POP3/IMAP/Telnet/Redis）",
  desc: "从 TCP 流里抓 USER/PASS、AUTH、MAIL FROM/RCPT TO、LOGIN、Redis 命令，邮件正文导出为 .eml。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [{ key: "all", label: "连 Telnet 全文一起显示", type: "bool", default: true }],
  runFile: async (bytes, p) => {
    const cap = parseCapture(bytes);
    const { streams } = buildStreams(cap.packets, cap.linktype);
    const rows = [], files = [];
    for (const s of streams.values()) {
      const ports = [s.dport, s.sport];
      const svc = ports.map((x) => PORT_HINT[x]).find((x) => x);
      const isPlain = ports.some((x) => [21, 23, 25, 110, 143, 587, 6379, 1433, 3306].includes(x));
      if (!isPlain) continue;
      const c2s = s.pieces.c2s, s2c = s.pieces.s2c;
      if (!c2s.length && !s2c.length) continue;
      const ct = ascii(c2s.subarray(0, 8192)), st = ascii(s2c.subarray(0, 4096));
      const combined = ct + "\n" + st;
      const lines = [`══ ${s.key}  (${svc || "?"})`];
      const grab = (re, label) => {
        const found = [...combined.matchAll(re)].map((m) => m.slice(1).filter(Boolean).join(" ").trim());
        if (found.length) lines.push(`  ${label}: ${found.join(" | ")}`);
      };
      grab(/(?:^|\n)USER ([^\r\n]*)/gi, "FTP/POP3 用户名");
      grab(/(?:^|\n)PASS ([^\r\n]*)/gi, "FTP/POP3 密码");
      grab(/(?:^|\n)AUTH PLAIN ([A-Za-z0-9+/=]+)/gi, "SMTP AUTH PLAIN(b64)");
      grab(/(?:^|\n)MAIL FROM:\s*<?([^>\r\n]*)>?/gi, "发件人");
      grab(/(?:^|\n)RCPT TO:\s*<?([^>\r\n]*)>?/gi, "收件人");
      grab(/(?:^|\n)LOGIN ([^\r\n]*)/gi, "IMAP 登录参数");
      const redis = [...combined.matchAll(/\*(\d+)\r\n((?:\$\d+\r\n[^\r\n]*\r\n)+)/g)];
      if (redis.length) lines.push(`  Redis 命令 ${redis.length} 条：${redis.slice(0, 6).map((m) => m[2].replace(/\$\d+\r\n/g, "").replace(/\r\n/g, " ").trim()).join(" | ")}`);
      // SMTP DATA 正文
      const dataIdx = combined.search(/(?:^|\n)DATA\s*\r?\n/i);
      if (dataIdx >= 0) {
        const after = combined.slice(dataIdx).replace(/^[^\n]*\n/, "");
        const endIdx = after.search(/\r?\n\.\r?\n/);
        const body = (endIdx >= 0 ? after.slice(0, endIdx) : after).slice(0, 200000);
        if (body.trim()) {
          lines.push(`  邮件正文 ${fmtSize(body.length)} 已导出`);
          files.push({ name: `mail_${files.length + 1}.eml`, mime: "message/rfc822", bytes: strBytes(body) });
        }
      }
      if (svc === "Telnet" && p.all) {
        const clean = combined.replace(/[^\x09\x0a\x0d\x20-\x7e\u4e00-\u9fff]/g, "").slice(0, 600);
        if (clean.trim()) lines.push(`  Telnet 明文：${clean.replace(/\r/g, "").slice(0, 400)}`);
      }
      if (lines.length > 1) rows.push(lines.join("\n"));
    }
    if (!rows.length) return { text: "未发现明文认证流量（或全部走 TLS）。试试「TLS 指纹与证书」确认是否加密。" };
    return {
      text: [`命中 ${rows.length} 条明文会话\n\n`, ...rows.slice(0, 40)].join("\n") +
        "\n\n提示：这些凭据可直接复用到「口令 / 字典」分类做横向，但仅限授权测试环境。",
      files,
    };
  },
});

/* ================= 5. DNS 隧道还原 ================= */
function dnsName(payload) {
  if (!payload || payload.length < 13) return null;
  const qd = (payload[4] << 8) | payload[5];
  if (!qd) return null;
  let off = 12;
  const labels = [];
  while (off < payload.length) {
    const len = payload[off];
    if (len === 0) { off++; break; }
    if ((len & 0xc0) === 0xc0) { off += 2; break; }
    labels.push(bytesStr(payload.subarray(off + 1, off + 1 + len)));
    off += len + 1;
  }
  const type = (payload[off] << 8) | payload[off + 1];
  return { name: labels.join("."), labels, type, isQuery: ((payload[2] << 8) | payload[3]) & 0x8000 ? false : true };
}

register({
  id: "pcap-dns-tunnel",
  cat: "protocol",
  name: "DNS 隧道还原",
  desc: "统计子域长度/熵/唯一度判定隧道，自动按 base32/base64/hex 解码子域标签并拼接外传内容。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [
    { key: "base", label: "隧道根域（留空=自动取最高频后缀）", type: "text", default: "" },
    { key: "enc", label: "编码", type: "select", default: "auto", options: [
      { value: "auto", label: "自动" }, { value: "base32", label: "base32" }, { value: "base64", label: "base64" },
      { value: "hex", label: "hex" }, { value: "raw", label: "原样拼接" },
    ] },
  ],
  runFile: async (bytes, p) => {
    const cap = parseCapture(bytes);
    const { decoded } = buildStreams(cap.packets, cap.linktype);
    const qs = [];
    for (const { pkt, d } of decoded) {
      if (d.proto !== "UDP" || !(d.sport === 53 || d.dport === 53)) continue;
      const n = dnsName(d.payload);
      if (!n || !n.isQuery || !n.name) continue;
      qs.push({ ts: pkt.ts, name: n.name, labels: n.labels, src: d.src });
    }
    if (!qs.length) return { text: "没有 DNS 查询。" };

    // 后缀频次
    const suf = new Map();
    for (const q of qs) {
      const L = q.labels;
      if (L.length >= 2) {
        const k = L.slice(-2).join(".");
        suf.set(k, (suf.get(k) || 0) + 1);
      }
    }
    const autoBase = [...suf.entries()].sort((a, b) => b[1] - a[1])[0];
    const base = String(p.base || (autoBase ? autoBase[0] : "")).toLowerCase();
    const picked = qs.filter((q) => q.name.toLowerCase().endsWith(base));
    const subs = picked.map((q) => q.labels.slice(0, Math.max(0, q.labels.length - base.split(".").length)).join("")).filter(Boolean);
    const lens = subs.map((s) => s.length);
    const avgLen = lens.length ? lens.reduce((a, b) => a + b, 0) / lens.length : 0;
    const uniq = new Set(subs).size;
    const charset = (() => {
      const set = new Set();
      for (const s of subs) for (const c of s) if (/[A-Za-z0-9]/.test(c)) set.add(c.toLowerCase() === c ? "a-z" : "A-Z");
      return [...set].join("+") || "-";
    })();
    const isB32 = subs.every((s) => /^[a-z2-7]+$/i.test(s));
    const isHex = subs.every((s) => /^[0-9a-f]+$/i.test(s));
    const enc = !p.enc || p.enc === "auto" ? (isHex ? "hex" : isB32 ? "base32" : "base64") : p.enc;

    const decOne = (s) => {
      try {
        if (enc === "raw") return s;
        if (enc === "hex") return bytesStr(new Uint8Array((s.match(/../g) || []).map((h) => parseInt(h, 16))));
        if (enc === "base32") {
          const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
          let bits = "";
          for (const ch of s.toUpperCase()) {
            const v = A.indexOf(ch);
            if (v < 0) continue;
            bits += v.toString(2).padStart(5, "0");
          }
          const out = [];
          for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
          return bytesStr(new Uint8Array(out));
        }
        // base64（urlsafe 兼容）
        const t = s.replace(/-/g, "+").replace(/_/g, "/");
        const pad = t + "=".repeat((4 - (t.length % 4)) % 4);
        const bin = atob(pad);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return bytesStr(out);
      } catch { return ""; }
    };
    const joined = subs.map(decOne).join("");
    const printable = joined ? joined.replace(/[^\x20-\x7e\u4e00-\u9fff]/g, "") : "";
    const score = joined ? printable.length / Math.max(joined.length, 1) : 0;

    const verdict = [];
    if (picked.length > 20 && uniq > picked.length * 0.7) verdict.push("查询量高 + 子域高度唯一 → 典型 DNS 隧道");
    if (avgLen > 30) verdict.push(`平均子域长度 ${avgLen.toFixed(0)} 字符（正常域名通常 < 20）`);
    if (score > 0.85 && printable.length > 16) verdict.push("解码结果可打印率高 → 编码方式选对了");

    return {
      text: [
        `DNS 查询 ${qs.length} 条，匹配根域「${base || "(无)"}」${picked.length} 条　唯一子域 ${uniq}　平均长度 ${avgLen.toFixed(0)}　字符集 ${charset}`,
        `判定编码：${enc}${p.enc === "auto" ? "（自动）" : ""}　解码可打印率 ${(score * 100).toFixed(0)}%`,
        verdict.length ? "判定：" + verdict.join("；") : "判定：未达到隧道特征阈值，可能是正常解析或低频隧道",
        "",
        "解码拼接（前 1200 字符）：",
        printable.slice(0, 1200) || "(空)",
        "",
        "原始子域样本（前 25 条）：",
        ...subs.slice(0, 25).map((s) => "  " + s),
        "",
        "继续：把解码结果丢进「Base64 / 压缩」判断是否还有一层；若是分块传输，注意块序号在子域开头。",
      ].join("\n"),
    };
  },
});

/* ================= 6. 隐蔽信道扫描 ================= */
register({
  id: "pcap-covert",
  cat: "protocol",
  name: "隐蔽信道扫描",
  desc: "扫 ICMP 载荷、DNS TXT、非标准端口 ASCII、HTTP 头里的长 base64/hex，给出信道类型与可疑度。",
  tags: ["forensic"],
  kind: "file",
  params: [{ key: "min", label: "最小可疑长度", type: "number", default: 24 }],
  runFile: async (bytes, p) => {
    const cap = parseCapture(bytes);
    const { decoded } = buildStreams(cap.packets, cap.linktype);
    const min = Number(p.min) || 24;
    const hits = [];
    const icmpSizes = new Map();
    for (const { pkt, d } of decoded) {
      if (!d || !d.payload) continue;
      if (d.proto === "ICMP") {
        const L = d.payload.length;
        icmpSizes.set(L, (icmpSizes.get(L) || 0) + 1);
        if (L >= 16) {
          const txt = ascii(d.payload);
          const printRatio = printableRatio(d.payload);
          if (printRatio > 0.9) hits.push(`ICMP 载荷可打印（${L} 字节）箱 ${d.src}→${d.dst}\n    ${txt.slice(0, 160)}`);
          else if (shannonEntropy(d.payload) > 6.5) hits.push(`ICMP 载荷高熵（${L} 字节，熵 ${shannonEntropy(d.payload).toFixed(2)}）箱 ${d.src}→${d.dst} → 疑似加密外传`);
        }
      }
      if (d.proto === "UDP" && d.sport !== 53 && d.dport !== 53) {
        if (d.payload.length >= min && printableRatio(d.payload) > 0.95) {
          const t = ascii(d.payload);
          if (/[A-Za-z]{6,}/.test(t)) hits.push(`UDP ${d.src}:${d.sport}→${d.dst}:${d.dport} 明文（${d.payload.length} 字节）\n    ${t.slice(0, 160)}`);
        }
      }
      if (d.proto === "TCP" && d.payload && d.payload.length > min) {
        const isWebPort = [80, 443, 8080, 8443].includes(d.dport) || [80, 443, 8080, 8443].includes(d.sport);
        if (!isWebPort && printableRatio(d.payload) > 0.97) {
          const t = ascii(d.payload);
          if (!/^(SSH-|220 |\+OK|\* OK|HTTP\/)/.test(t)) hits.push(`TCP 非标端口明文 ${d.src}:${d.sport}→${d.dst}:${d.dport}（${d.payload.length} 字节）\n    ${t.slice(0, 160)}`);
        }
      }
      if (d.proto === "TCP" && d.payload) {
        const s = bytesStr(d.payload.subarray(0, 4096));
        const m = s.match(/(?:^|\r\n)(X-[A-Za-z0-9-]+|Cookie|Referer): ([A-Za-z0-9+/=_\-.]{24,})/g);
        if (m) hits.push(`HTTP 头夹带长串（${d.src}→${d.dst}）：${m.slice(0, 3).join(" / ").slice(0, 180)}`);
      }
      if (d.proto === "UDP" && (d.sport === 53 || d.dport === 53) && d.payload.length > 40) {
        const s = bytesStr(d.payload);
        if (/\x00\x10/.test(s) || /TXT/i.test(s)) {
          const blobs = s.match(/[\x20-\x7e]{24,}/g);
          if (blobs) hits.push(`DNS 应答里的长可打印串（${d.src}→${d.dst}）：${blobs.join(" | ").slice(0, 200)}`);
        }
      }
      void pkt;
    }
    if (!hits.length) {
      return {
        text: [
          "未命中明文隐蔽信道特征。",
          "",
          "仍值得手工确认的三处：",
          "  1) ICMP 载荷长度是否恒定且偏大（隧道常固定 32/64 字节）→ 看「ICMP 载荷 / 隧道」拼接。",
          "  2) TCP 序列号/确认号低位是否被用作 bit 通道（本工具不判定，需按序导出后用位平面看）。",
          "  3) DNS 子域是否编码 → 用「DNS 隧道还原」。",
        ].join("\n"),
      };
    }
    const sizeList = [...icmpSizes.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
    return {
      text: [
        `可疑点 ${hits.length} 处`,
        sizeList.length ? `ICMP 载荷长度分布：${sizeList.map(([k, v]) => `${k}B×${v}`).join("  ")}` : "",
        "",
        ...hits.slice(0, 30),
      ].filter(Boolean).join("\n"),
    };
  },
});

/* ================= 7. 扫描 / 爆破识别 ================= */
register({
  id: "pcap-recon",
  cat: "traffic",
  name: "扫描 / 爆破识别",
  desc: "统计单源多端口 SYN（端口扫描）、多源同端口（口令爆破）、RST 比例、时序节奏，给出攻击阶段判断。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [{ key: "th", label: "端口数阈值（判扫描）", type: "number", default: 12 }],
  runFile: async (bytes, p) => {
    const cap = parseCapture(bytes);
    const { decoded } = buildStreams(cap.packets, cap.linktype);
    const th = Number(p.th) || 12;
    const synBySrc = new Map(), synByDstPort = new Map();
    let syn = 0, synack = 0, rst = 0, fin = 0, total = 0;
    const timeline = [];
    for (const { pkt, d } of decoded) {
      if (d.proto !== "TCP") continue;
      total++;
      const f = d.flags;
      if (f & 0x02 && !(f & 0x10)) {
        syn++;
        if (!synBySrc.has(d.src)) synBySrc.set(d.src, { ports: new Set(), dsts: new Set(), n: 0, first: pkt.ts, last: 0 });
        const e = synBySrc.get(d.src);
        e.ports.add(d.dport); e.dsts.add(d.dst); e.n++; e.last = Math.max(e.last, pkt.ts);
        if (!synByDstPort.has(d.dport)) synByDstPort.set(d.dport, new Set());
        synByDstPort.get(d.dport).add(d.src);
        timeline.push({ ts: pkt.ts, src: d.src, dport: d.dport });
      }
      if ((f & 0x12) === 0x12) synack++;
      if (f & 0x04) rst++;
      if (f & 0x01) fin++;
    }
    const scanners = [...synBySrc.entries()].filter(([, e]) => e.ports.size >= th).sort((a, b) => b[1].ports.size - a[1].ports.size);
    const bruters = [...synByDstPort.entries()].filter(([, s]) => s.size >= 5).sort((a, b) => b[1].size - a[1].size);
    const span = (e) => e.last > e.first ? ((e.last - e.first) / 1000).toFixed(1) + "s" : "瞬时";
    const rate = (e) => e.last > e.first ? (e.n / ((e.last - e.first) / 1000)).toFixed(1) + " pkt/s" : "—";
    return {
      text: [
        `TCP 包 ${total}　SYN ${syn}　SYN-ACK ${synack}　RST ${rst}　FIN ${fin}`,
        `握手成功率 ${syn ? ((synack / syn) * 100).toFixed(0) : 0}%（低 = 目标端口大量关闭/被防火墙 RST）`,
        "",
        `端口扫描嫌疑（目的端口 ≥ ${th}）：${scanners.length} 个源`,
        ...scanners.slice(0, 10).map(([ip, e]) => `  ${ip.padEnd(16)} ${e.ports.size} 端口 / ${e.dsts.size} 主机　${e.n} SYN　${span(e)}　${rate(e)}`),
        "",
        `单端口多方来源（爆破嫌疑）：${bruters.length} 个端口`,
        ...bruters.slice(0, 10).map(([port, s]) => `  ${String(port).padEnd(6)} ${PORT_HINT[port] || ""}　${s.size} 个源 IP`),
        "",
        "判读要点：",
        "  · 全端口扫描：目的端口数 > 1000，SYN 间隔极短（< 10ms）。",
        "  · 只扫常见端口：端口数 10~100，多为服务发现。",
        "  · 爆破：同一 dport 被 N 个源或同一源反复 SYN + 少量 ACK（应用层失败会在数据包层面重连）。",
        "  · RST 占比 > 70% 说明目标大面积关闭，扫描者可能已换目标。",
      ].join("\n"),
    };
  },
});

/* ================= 8. USB 鼠标轨迹 ================= */
register({
  id: "pcap-hid-mouse",
  cat: "protocol",
  name: "USB 鼠标轨迹还原",
  desc: "解 USBPcap 中断输入报告（按键/位移/滚轮），累加坐标并输出 SVG 轨迹图——鼠标画字的题直接出图。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [
    { key: "step", label: "坐标放大倍数", type: "number", default: 3 },
    { key: "dot", label: "画点（不画连线）", type: "bool", default: false },
  ],
  runFile: async (bytes, p, ctx) => {
    const cap = parseCapture(bytes);
    const isUsb = cap.linktype === 249 || cap.linktype === 220;
    const reports = [];
    if (cap.linktype === 249) {
      for (const pkt of cap.packets) {
        const d = pkt.data;
        if (d.length < 27) continue;
        const headerLen = d[0] | (d[1] << 8);
        const endpoint = d[21], transfer = d[22];
        const dataLen = d[23] | (d[24] << 8) | (d[25] << 16) | (d[26] << 24);
        if (transfer !== 2 || !(endpoint & 0x80)) continue;
        const pl = d.subarray(headerLen, headerLen + dataLen);
        if (pl.length >= 3 && pl.length <= 8) reports.push(pl);
      }
    } else if (cap.linktype === 220) {
      for (const pkt of cap.packets) {
        if (pkt.data.length >= 4 && pkt.data[0] <= 0x07) reports.push(pkt.data.subarray(0, 4));
      }
    }
    if (!reports.length) return { text: `未提取到鼠标报告（链路类型 ${cap.linktype}）。\n鼠标轨迹题必须是 USBPcap 抓包（链路类型 249）或 linux usbmon（220）；以太网 pcap 里没有 HID 报告。\n若只有键盘数据，用「USB HID 键盘还原」。` };

    let x = 0, y = 0, minX = 0, maxX = 0, minY = 0, maxY = 0;
    const pts = [];
    let left = 0, right = 0;
    for (const r of reports) {
      const btn = r[0];
      const dx = i8(r[1]), dy = i8(r[2]);
      if (btn & 1) left++;
      if (btn & 2) right++;
      if (!dx && !dy) continue;
      x += dx; y += dy;
      minX = Math.min(minX, x); maxX = Math.max(maxX, x);
      minY = Math.min(minY, y); maxY = Math.max(maxY, y);
      pts.push([x, y, btn & 1 ? 1 : 0]);
    }
    if (!pts.length) return { text: `鼠标报告 ${reports.length} 个，但没有位移（可能不是鼠标，或全部为零报告）。` };

    const step = Number(p.step) || 3;
    const pad = 10;
    const w = Math.max(40, (maxX - minX) * step + pad * 2);
    const h = Math.max(40, (maxY - minY) * step + pad * 2);
    const tx = (v) => (v - minX) * step + pad;
    const ty = (v) => (v - minY) * step + pad;
    const path = pts.map((q, i) => `${i ? "L" : "M"}${tx(q[0]).toFixed(1)},${ty(q[1]).toFixed(1)}`).join(" ");
    const dots = p.dot ? pts.map((q) => `<circle cx="${tx(q[0]).toFixed(1)}" cy="${ty(q[1]).toFixed(1)}" r="1.2" fill="#e11"/>`).join("") : "";
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${w.toFixed(0)}" height="${h.toFixed(0)}" viewBox="0 0 ${w.toFixed(0)} ${h.toFixed(0)}"><rect width="100%" height="100%" fill="#fff"/><path d="${path}" fill="none" stroke="#111" stroke-width="1.1" stroke-linejoin="round"/>${dots}</svg>`;

    return {
      text: [
        `鼠标报告 ${reports.length} 个，有效位移 ${pts.length} 次`,
        `轨迹范围 X ${minX}~${maxX}（跨度 ${maxX - minX}）　Y ${minY}~${maxY}（跨度 ${maxY - minY}）`,
        `左键按下 ${left} 次，右键 ${right} 次　${left ? "" : "（无按键 = 纯移动，多半是画图/签名）"}`,
        "",
        `已生成 SVG 轨迹：${w.toFixed(0)}×${h.toFixed(0)}，坐标已按 ${step}× 放大。`,
        "若轨迹是字：把 SVG 用浏览器打开，或用「图片隐写」里的转换工具转 PNG；Y 轴方向按屏幕坐标（向下为正）。",
        "",
        `前 20 个点：${pts.slice(0, 20).map((q) => `(${q[0]},${q[1]})`).join(" ")}`,
      ].join("\n"),
      files: [{ name: `mouse_trace_${ctx.name ? ctx.name.replace(/\.[^.]+$/, "") : "usb"}.svg`, mime: "image/svg+xml", bytes: strBytes(svg) }],
    };
  },
});

/* ================= 10. 流量情报速览（网址 / 文件 / 工具 / 口令） ================= */

const INTEL_TOOL_UA = [
  ["sqlmap", "SQL 注入 / 自动化利用", /\bsqlmap\b/i],
  ["Nmap", "端口 / 服务扫描", /\bnmap\b|nmap scripting engine/i],
  ["Masscan", "高速端口扫描", /\bmasscan\b/i],
  ["Nikto", "Web 漏洞扫描", /\bnikto\b/i],
  ["Dirsearch", "目录 / 路径爆破", /\bdirsearch\b/i],
  ["Gobuster", "目录 / 路径爆破", /\bgobuster\b/i],
  ["ffuf", "目录 / 参数爆破", /\bffuf\b/i],
  ["wfuzz", "目录 / 参数爆破", /\bwfuzz\b/i],
  ["dirb", "目录 / 路径爆破", /\bdirb\b/i],
  ["Nuclei", "模板化漏洞扫描", /\bnuclei\b/i],
  ["xray", "被动 / 主动漏洞扫描", /\bxray\b/i],
  ["AWVS / Acunetix", "Web 漏洞扫描", /acunetix|awvs|\bwvs\b/i],
  ["Nessus", "漏洞扫描", /\bnessus\b/i],
  ["OpenVAS", "漏洞扫描", /openvas/i],
  ["Burp Suite", "Web 抓包 / 重放 / 爆破", /\bburp\b/i],
  ["OWASP ZAP", "Web 抓包 / 扫描", /zaproxy|owasp[- ]?zap/i],
  ["Wpscan", "WordPress 扫描", /\bwpscan\b/i],
  ["WhatWeb", "Web 指纹识别", /\bwhatweb\b/i],
  ["Hydra", "口令爆破", /\bhydra\b/i],
  ["Medusa", "口令爆破", /\bmedusa\b/i],
  ["Metasploit", "漏洞利用框架", /metasploit|meterpreter|msfvenom/i],
  ["Cobalt Strike", "C2 / 后渗透平台", /cobalt\s*strike/i],
  ["蚁剑 AntSword", "WebShell 管理工具", /antsword|ant_sword|ant-sword/i],
  ["冰蝎 Behinder", "WebShell 管理工具", /behinder/i],
  ["哥斯拉 Godzilla", "WebShell 管理工具", /godzilla/i],
  ["中国菜刀", "WebShell 管理工具", /菜刀|caidao|chopper/i],
  ["curl", "命令行 HTTP 客户端", /\bcurl\//i],
  ["Wget", "命令行下载工具", /\bwget\//i],
  ["python-requests", "Python 脚本请求", /python-requests|python-urllib|aiohttp/i],
  ["Go-http-client", "Go 程序请求", /go-http-client/i],
  ["PowerShell", "Windows 脚本 / 下载", /powershell|winhttp|windows-?powershell/i],
  ["Java / OkHttp", "Java 客户端请求", /java\/|okhttp|apache-httpclient/i],
];

const INTEL_TOOL_TEXT = [
  ["sqlmap", "SQL 注入 / 自动化利用", /\bsqlmap\b/i],
  ["蚁剑 AntSword", "WebShell 管理工具", /antsword/i],
  ["冰蝎 Behinder", "WebShell 管理工具", /behinder/i],
  ["哥斯拉 Godzilla", "WebShell 管理工具", /godzilla/i],
  ["中国菜刀", "WebShell 管理工具", /菜刀|chopper|caidao/i],
  ["Metasploit", "漏洞利用框架", /meterpreter|msfvenom|metasploit/i],
  ["Nmap", "端口 / 服务扫描", /nmap scripting engine/i],
  ["Nuclei", "模板化漏洞扫描", /\bnuclei\b/i],
  ["dirsearch", "目录 / 路径爆破", /\bdirsearch\b/i],
  ["Hydra", "口令爆破", /\bhydra\b/i],
];

const INTEL_ATTACKS = [
  ["SQL 注入", /(^|[\s'"()])union(?:\s+all)?\s+select\b|information_schema|extractvalue\s*\(|updatexml\s*\(|\bsleep\s*\(\s*\d|\bbenchmark\s*\(|waitfor\s+delay|['"]\s*(?:or|and)\s+['"]?\d+['"]?\s*=\s*['"]?\d/i],
  ["XSS 跨站脚本", /<script\b|onerror\s*=|onload\s*=|javascript:|document\.cookie|alert\s*\(/i],
  ["路径穿越 / 文件包含", /\.\.\/(?:\.\.\/)*|%2e%2e%2f|%2e%2e\/|php:\/\/|file:\/\/|\/etc\/(?:passwd|shadow)|win\.ini|boot\.ini/i],
  ["命令注入", /(?:^|[;&|])\s*(?:whoami|uname\s+-a|ipconfig|ifconfig|net\s+user|cat\s+\/etc\/passwd|ls\s+-la)\b|\$\([^)]{1,80}\)|`[^`]{1,80}`/i],
  ["WebShell 代码", /<\?php[\s\S]{0,300}(?:eval|assert|system|shell_exec|passthru)\s*\(|(?:eval|assert|base64_decode)\s*\(\s*\$_(?:POST|GET|REQUEST)/i],
];

const INTEL_PATH_RE = /(?:\/(?:etc|var|usr|home|root|tmp|opt|proc|sys|www|srv|mnt|data|app|inetpub|windows|boot|dev)(?:\/[A-Za-z0-9._@+\-\u4e00-\u9fff]{1,80}){1,8}|[A-Za-z]:\\(?:[^\\\s"'<>|?*]{1,60}\\){1,8}[^\\\s"'<>|?*]{1,60})/g;
const INTEL_FLAG_RE = /\b(?:NSSCTF|flag|ctf|FSCTF|DASCTF|ISCC|HNCTF|BUUCTF|CTFshow|GEEK|NPUCTF|SWPUCTF)\{[^{}\r\n]{1,200}\}/gi;

function intelB64Bytes(s) {
  try {
    const bin = atob(String(s).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/"));
    const u = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    return u;
  } catch { return new Uint8Array(0); }
}

function intelDecode(s, plus = false) {
  let t = String(s);
  if (plus) t = t.replace(/\+/g, " ");
  try { return decodeURIComponent(t); } catch { return t; }
}

function intelClean(b) {
  return bytesStr(b).replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "").replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]+/g, " ");
}

async function intelBodyText(m, cap = 400000) {
  if (!m.body || !m.body.length) return "";
  let b = m.body;
  if (/gzip/i.test(m.headers["content-encoding"] || "") && b.length < (4 << 20)) {
    try { b = await gzipInflate(b); } catch { /* 保留原样 */ }
  }
  return bytesStr(b.subarray(0, cap));
}

function intelMultipart(text) {
  const fields = [], files = [];
  const parts = text.split(/\r?\n--[^\r\n]*/);
  for (const part of parts) {
    const m = part.match(/content-disposition:\s*form-data;?([^\r\n]*)/i);
    if (!m) continue;
    const attrs = m[1];
    const nameM = attrs.match(/\bname="([^"]*)"/i);
    const fnM = attrs.match(/\bfilename="([^"]*)"/i);
    let val = "";
    const sep = part.search(/\r?\n\r?\n/);
    if (sep >= 0) val = part.slice(sep).replace(/^\r?\n\r?\n/, "").replace(/\r?\n$/, "");
    if (fnM) files.push({ field: nameM ? nameM[1] : "", name: fnM[1], size: val.length });
    else if (nameM) fields.push([nameM[1], val.slice(0, 2000)]);
  }
  return { fields, files };
}

function intelFormPairs(text, ct) {
  const pairs = [];
  let files = [];
  if (/multipart\/form-data/i.test(ct)) {
    const mp = intelMultipart(text);
    for (const [k, v] of mp.fields) pairs.push([k, v]);
    files = mp.files;
    return { pairs, files };
  }
  if (/application\/json/i.test(ct) || /^\s*[\[{]/.test(text)) {
    try {
      const walk = (o, d) => {
        if (!o || typeof o !== "object" || d > 4) return;
        for (const [k, v] of Object.entries(o)) {
          if (v && typeof v === "object") walk(v, d + 1);
          else if (v !== null && v !== undefined) pairs.push([k, String(v)]);
        }
      };
      walk(JSON.parse(text), 0);
      return { pairs, files };
    } catch { /* fallback regex */ }
    for (const m of text.matchAll(/"([A-Za-z0-9_.-]{1,40})"\s*:\s*"([^"]{0,1000})"/g)) pairs.push([m[1], m[2]]);
    return { pairs, files };
  }
  for (const seg of text.split("&")) {
    if (!seg) continue;
    const i = seg.indexOf("=");
    const k = i >= 0 ? seg.slice(0, i) : seg;
    const v = i >= 0 ? seg.slice(i + 1) : "";
    pairs.push([intelDecode(k, true), intelDecode(v, true)]);
  }
  return { pairs, files };
}

function intelUrlParts(rawPath) {
  const q = rawPath.indexOf("?");
  const path = q >= 0 ? rawPath.slice(0, q) : rawPath;
  const query = q >= 0 ? rawPath.slice(q + 1) : "";
  const pairs = [];
  if (query) {
    for (const seg of query.split("&")) {
      if (!seg) continue;
      const i = seg.indexOf("=");
      const k = i >= 0 ? seg.slice(0, i) : seg;
      const v = i >= 0 ? seg.slice(i + 1) : "";
      pairs.push([intelDecode(k, true), intelDecode(v, true)]);
    }
  }
  return {
    path,
    query,
    pairs,
    decodedPath: intelDecode(path),
    queryDecoded: pairs.map(([k, v]) => `${k}=${v}`).join("&"),
  };
}

function intelCredsFromPairs(pairs) {
  let user = "", pass = "";
  for (const [k, v] of pairs) {
    const lk = k.toLowerCase().trim();
    if (!user && /^(user|username|uname|account|email|login|loginname|uid|user_id|userid|user_name)$/.test(lk)) user = v;
    if (!pass && /^(pass|passwd|password|pwd|passcode|pass_word|user_pass|userpass|passw)$/.test(lk)) pass = v;
  }
  return { user: String(user || "").slice(0, 200), pass: String(pass || "").slice(0, 200) };
}

function intelUrlTags(ex) {
  const tags = [];
  const lu = ex.decodedPath.toLowerCase();
  const ext = (lu.match(/\.([a-z0-9]{1,6})$/) || [])[1] || "";
  const dyn = /^(php\d?|phtml|jsp|jspx|asp|aspx|ashx|asmx|cgi|pl|py|do|action)$/.test(ext);
  const pn = new Set(ex.pairs.map(([k]) => k.toLowerCase()));
  const execParam = ["cmd", "exec", "command", "shell", "run"].find((k) => pn.has(k));
  const hasUser = [...pn].some((k) => /^(user|username|uname|account|email|login|loginname|uid|user_id|userid|user_name)$/.test(k));
  const hasPass = [...pn].some((k) => /^(pass|passwd|password|pwd|passcode|pass_word|user_pass|userpass|passw)$/.test(k));
  const all = (ex.queryDecoded + "\n" + ex.reqText.slice(0, 40000));
  const add = (t) => { if (!tags.includes(t)) tags.push(t); };

  if (INTEL_ATTACKS[4][1].test(ex.reqText) || (dyn && (execParam || pn.has("z0")))) add("疑似 WebShell 通信");
  else if (dyn && pn.has("pass") && !hasUser) add("疑似 WebShell 通信");
  if (INTEL_ATTACKS[0][1].test(all) || /sqlmap/i.test(ex.ua)) add("SQL 注入探测");
  if (INTEL_ATTACKS[1][1].test(all)) add("XSS 探测");
  if (INTEL_ATTACKS[2][1].test(ex.decodedPath + " " + ex.queryDecoded)) add("路径穿越 / 文件读取");
  if (INTEL_ATTACKS[3][1].test(ex.queryDecoded) || (execParam && ex.pairs.some(([k, v]) => k.toLowerCase() === execParam && String(v).trim()))) add("命令执行参数");
  if (ex.files.length || /multipart\/form-data/i.test(ex.ct) || /upload|upfile|file_?upload|ueditor|kindeditor|fckeditor|attach/i.test(lu)) add("文件上传");
  if (/login|signin|sign-in|dologin|auth|passport|user_login|admin_login|session\/?$/.test(lu) || (hasUser && hasPass)) add("登录 / 认证");
  if (/admin|manage|manager|console|dashboard|backend|phpmyadmin|wp-admin/i.test(lu)) add("后台 / 管理面板");
  if (/\.git(\/|$)|\.svn|\.env\b|web\.config|wp-config\.php|config\.php|config\.json|\.bak\b|\.old\b|\.sql\b|backup|phpinfo|phpmyadmin|\.ds_store|\.htaccess|\/etc\/passwd/i.test(lu)) add("敏感文件 / 配置探测");
  if (dyn) add("动态脚本");
  if (/shell|webshell|cmd|eval/i.test(lu) && dyn) add("疑似 WebShell 地址");
  if (/\.(png|jpe?g|gif|bmp|ico|svg|webp|css|js|map|woff2?|ttf|eot|mp[34]|avi|mov)$/i.test(lu)) add("静态资源");
  if (/\.(zip|rar|7z|tar|gz|tgz|sql|bak|old|pdf|docx?|xlsx?|pptx?|csv|txt|conf|ini|log)$/i.test(lu)) add("文件下载 / 文档");
  if (/\/api\/|\.json$/.test(lu) || /json/i.test(ex.ct) || /xmlhttprequest/i.test(ex.reqHeaders["x-requested-with"] || "")) add("API 接口");
  if (!tags.length) add("普通页面 / 请求");
  return tags;
}

register({
  id: "pcap-intel",
  cat: "traffic",
  name: "流量情报速览（网址 / 文件 / 工具 / 口令）",
  desc: "直接读懂 pcap：还原访问网址及其用途（登录/上传/后台/WebShell/注入探测/敏感文件…）、被访问或上传的文件路径、入侵工具 UA/指纹、明文与表单口令、Token/Cookie、命令回显和 flag。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [
    { key: "max", label: "每节最多展示条数", type: "number", default: 30 },
    { key: "all", label: "连同静态资源/普通页面一起列出网址", type: "bool", default: false },
  ],
  runFile: async (bytes, p, ctx) => {
    let cap;
    try { cap = parseCapture(bytes); } catch (e) { return { text: `无法解析为 pcap/pcapng：${e && e.message || e}\n请确认拖入的是抓包文件（pcap 或 pcapng）。` }; }
    const { streams, decoded } = buildStreams(cap.packets, cap.linktype);
    const max = Math.max(5, Number(p.max) || 30);
    const showAll = !!p.all;

    const urlMap = new Map();
    const pathMap = new Map();
    const toolMap = new Map();
    const attackMap = new Map();
    const credMap = new Map();
    const tokenSet = new Set();
    const cookieSet = new Set();
    const flagSet = new Set();
    const fileSet = new Set();
    const cmdRecords = [];
    const attemptGroups = new Map();
    const noteSet = new Set();
    const dnsNames = new Map();

    const addTool = (name, kind, evidence) => {
      if (!toolMap.has(name)) toolMap.set(name, { name, kind, count: 0, evidence: new Set() });
      const t = toolMap.get(name);
      t.count++;
      if (evidence && t.evidence.size < 4) t.evidence.add(String(evidence).slice(0, 160));
    };
    const addAttack = (label, evidence) => {
      if (!attackMap.has(label)) attackMap.set(label, { label, count: 0, evidence: new Set() });
      const a = attackMap.get(label);
      a.count++;
      if (evidence && a.evidence.size < 4) a.evidence.add(String(evidence).slice(0, 160));
    };
    const addCred = (rec) => {
      const key = [rec.type, rec.user || "", rec.pass || "", rec.where || ""].join("|");
      if (!credMap.has(key)) credMap.set(key, { ...rec, count: 0 });
      credMap.get(key).count++;
    };
    const addPath = (path, kind, detail = "") => {
      const key = String(path || "").trim();
      if (!key || key === "/") return;
      if (!pathMap.has(key)) pathMap.set(key, { path: key, kinds: new Set(), count: 0, detail });
      const e = pathMap.get(key);
      e.count++;
      const ks = Array.isArray(kind) ? kind : (kind ? [kind] : []);
      for (const k of ks) if (k) e.kinds.add(k);
      if (detail && !e.detail) e.detail = detail;
    };
    const addFlag = (text) => {
      if (!text) return;
      const m = String(text).match(INTEL_FLAG_RE);
      if (m) for (const f of m) flagSet.add(f);
    };

    /* ---- 1) HTTP 交换解析 ---- */
    for (const s of streams.values()) {
      const otherEndpoint = s.key.split("|").find((x) => x !== s.client) || s.client;
      for (const [reqDir, resDir] of [["c2s", "s2c"], ["s2c", "c2s"]]) {
        const reqBuf = s.pieces[reqDir], resBuf = s.pieces[resDir];
        if (!reqBuf.length) continue;
        const reqs = httpMessages(reqBuf).filter((m) => m.kind === "req");
        if (!reqs.length) continue;
        const ress = resBuf.length ? httpMessages(resBuf).filter((m) => m.kind === "res") : [];
        const reqSrcEp = reqDir === "c2s" ? s.client : otherEndpoint;
        const reqDstEp = reqDir === "c2s" ? otherEndpoint : s.client;
        const clientIp = reqSrcEp.replace(/:\d+$/, "");
        const serverIp = reqDstEp.replace(/:\d+$/, "");
        const dstPort = Number((reqDstEp.match(/:(\d+)$/) || [])[1] || 0);
        for (let i = 0; i < reqs.length; i++) {
          const rq = reqs[i], rs = ress[i] || null;
          const parts = intelUrlParts(rq.path);
          const reqText = await intelBodyText(rq);
          const resText = rs ? await intelBodyText(rs) : "";
          const ct = (rq.headers["content-type"] || "").split(";")[0].trim();
          const bp = intelFormPairs(reqText, rq.headers["content-type"] || "");
          const pairs = [...parts.pairs, ...bp.pairs];
          const ua = rq.headers["user-agent"] || "";
          const hostHdr = (rq.headers.host || "").split(":")[0];
          const host = rq.headers.host || hostHdr || serverIp;
          const scheme = dstPort === 443 || dstPort === 8443 ? "https" : "http";
          const fullUrl = /^https?:\/\//i.test(rq.path) ? rq.path : `${scheme}://${host}${rq.path}`;
          const ex = {
            src: clientIp, method: rq.method, rawPath: rq.path, path: parts.path, decodedPath: parts.decodedPath,
            queryDecoded: parts.queryDecoded, pairs, files: bp.files, scheme, host, fullUrl, ua, ct,
            reqHeaders: rq.headers, resHeaders: rs ? rs.headers : {}, status: rs ? rs.status : 0,
            reqText, resText, reqLen: rq.body.length, resLen: rs ? rs.body.length : 0,
          };
          ex.tags = intelUrlTags(ex);

          // 网址聚合
          const ukey = `${ex.method} ${host.toLowerCase()}${ex.decodedPath}`;
          if (!urlMap.has(ukey)) {
            urlMap.set(ukey, {
              method: ex.method, host, fullUrl: ex.fullUrl, decodedPath: ex.decodedPath,
              count: 0, statuses: new Set(), srcs: new Set(), tags: new Set(), samples: [],
            });
          }
          const u = urlMap.get(ukey);
          u.count++; for (const t of ex.tags) u.tags.add(t); if (ex.status) u.statuses.add(ex.status); u.srcs.add(ex.src);
          if (ex.pairs.length) {
            const interesting = ex.pairs.filter(([k]) => /^(cmd|exec|command|shell|z0|z1|pass|password|pwd|user|username|login|account|file|path|filename|url|id|q|query|search|code)$/i.test(k));
            const show = (interesting.length ? interesting : ex.pairs).slice(0, 6)
              .map(([k, v]) => `${k}=${String(v).replace(/[\r\n]+/g, " ").slice(0, 120)}`).join("&");
            if (show && !u.samples.includes(show) && u.samples.length < 3) u.samples.push(show);
          }

          // 工具 / 攻击手法
          for (const [name, kind, re] of INTEL_TOOL_UA) {
            if (re.test(ua)) addTool(name, kind, `UA: ${ua.slice(0, 120)}`);
          }
          const hayTool = `${ex.rawPath}\n${ex.queryDecoded}\n${ex.reqText.slice(0, 20000)}\n${(ex.reqHeaders.referer || "")}`;
          for (const [name, kind, re] of INTEL_TOOL_TEXT) {
            if (re.test(hayTool)) addTool(name, kind, `载荷命中 ${name} 特征`);
          }
          for (const [label, re] of INTEL_ATTACKS) {
            const hay = label === "路径穿越 / 文件包含"
              ? ex.decodedPath + " " + ex.queryDecoded
              : ex.queryDecoded + "\n" + ex.reqText.slice(0, 20000);
            if (re.test(hay)) addAttack(label, ex.method + " " + ex.decodedPath);
          }
          if (ex.tags.includes("疑似 WebShell 通信") || ex.tags.includes("WebShell 代码 / 通信")) addAttack("WebShell 通信", `${ex.method} ${ex.decodedPath}`);
          if (ex.tags.includes("疑似 WebShell 地址")) addAttack("疑似 WebShell 落地/访问", ex.decodedPath);

          // 文件 / 路径
          if (ex.decodedPath && ex.decodedPath !== "/") {
            let pkind = [];
            if (ex.tags.includes("疑似 WebShell 通信") || ex.tags.includes("疑似 WebShell 地址")) pkind.push("WebShell 地址");
            if (ex.tags.includes("敏感文件 / 配置探测") || ex.tags.includes("路径穿越 / 文件读取")) pkind.push("敏感文件 / 路径穿越");
            if (ex.tags.includes("文件上传")) pkind.push("上传接口");
            if (ex.tags.includes("文件下载 / 文档")) pkind.push("下载 / 文档");
            if (ex.tags.includes("动态脚本")) pkind.push("动态脚本");
            if (!pkind.length && !ex.tags.includes("静态资源")) pkind.push("访问路径");
            if (pkind.length) addPath(ex.decodedPath, pkind, `${ex.method} ${ex.status || ""}`);
          }
          for (const f of ex.files) addPath(f.name, "上传文件名", `${ex.method} ${ex.decodedPath}`);
          for (const [k, v] of ex.pairs) {
            if (/^(file|path|filename|dir|folder|filepath)$/i.test(k) && /[\\/]/.test(v)) addPath(v, "参数指定文件路径", ex.decodedPath);
          }
          const scanText = `${ex.decodedPath}\n${ex.queryDecoded}\n${ex.reqText.slice(0, 30000)}\n${ex.resText.slice(0, 30000)}`;
          for (const m of scanText.matchAll(INTEL_PATH_RE)) {
            const pth = m[0].slice(0, 220);
            if (/(?:\/etc\/(?:passwd|shadow)|\/web\.config|\/wp-config|\.ssh\/id_rsa|\/var\/www|\/wwwroot|\/uploads?\/|\\windows\\|\\inetpub\\|flag)/i.test(pth)) {
              const extra = [];
              if (/\/etc\/(?:passwd|shadow)|id_rsa|web\.config|wp-config|\.env|\.git/i.test(pth)) extra.push("系统 / 敏感文件");
              if (/uploads?\/|shell|webshell|cmd|eval|backdoor/i.test(pth)) extra.push("可疑 WebShell / 上传路径");
              if (/\/(?:var\/www|wwwroot|htdocs|inetpub|home)\//i.test(pth)) extra.push("站点根目录 / 主机路径");
              addPath(pth, ["载荷 / 回显中提及", ...extra], ex.decodedPath);
            }
          }
          // flag
          addFlag(scanText);

          // 凭据：Basic / Bearer / 表单 / 查询参数
          const auth = ex.reqHeaders.authorization || "";
          const bm = auth.match(/^Basic\s+(.+)$/i);
          if (bm) {
            const t = bytesStr(intelB64Bytes(bm[1]));
            const ci = t.indexOf(":");
            if (ci > 0) addCred({ type: "HTTP Basic", user: t.slice(0, ci), pass: t.slice(ci + 1), where: ex.fullUrl, src: ex.src, status: ex.status, extra: "" });
          } else if (/^Bearer\s+/i.test(auth)) {
            tokenSet.add(`Bearer ${auth.slice(7, 90)}${auth.length > 90 ? "…" : ""}`);
          }
          const cr = intelCredsFromPairs(pairs);
          if (cr.pass) {
            const sc = ex.resHeaders["set-cookie"];
            const ok = (ex.status === 302 || ex.status === 301 || ex.status === 200) && sc ? "响应 Set-Cookie（疑似登录成功）" : "";
            addCred({ type: "HTTP 表单 / 参数", user: cr.user, pass: cr.pass, where: `${ex.method} ${ex.fullUrl}`, src: ex.src, status: ex.status, extra: ok });
            const agKey = `${ex.src}|${ex.decodedPath}`;
            if (!attemptGroups.has(agKey)) attemptGroups.set(agKey, { src: ex.src, path: ex.decodedPath, count: 0, users: new Set(), passes: new Set(), statuses: new Set(), ok: false });
            const g = attemptGroups.get(agKey);
            g.count++; g.users.add(cr.user); g.passes.add(cr.pass); if (ex.status) g.statuses.add(ex.status); if (ok) g.ok = true;
          }
          if (ex.resHeaders["set-cookie"]) {
            const ck = String(ex.resHeaders["set-cookie"]).split(";")[0].slice(0, 140);
            if (cookieSet.size < 12) cookieSet.add(ck);
          }

          // 命令与回显
          for (const [k, v] of ex.pairs) {
            if (/^(cmd|exec|command|shell|query|code|run|system)$/i.test(k) && String(v).trim()) {
              const out = ex.resText.replace(/\s+/g, " ").trim().slice(0, 240);
              cmdRecords.push({ cmd: String(v).slice(0, 300), src: ex.src, url: `${ex.method} ${ex.decodedPath}`, out });
            }
          }
          // 下载文件名
          if (ex.resHeaders["content-disposition"]) {
            const fm = String(ex.resHeaders["content-disposition"]).match(/filename\*?=(?:UTF-8''|"?)([^";\r\n]+)/i);
            if (fm) addPath(intelDecode(fm[1].replace(/"/g, "")), "响应下载文件名", ex.decodedPath);
          }
          if (ex.tags.includes("文件下载 / 文档")) fileSet.add(`${ex.decodedPath}${ex.resLen ? `（${fmtSize(ex.resLen)}）` : ""}`);
        }
      }
    }

    /* ---- 2) 明文协议凭据 + 明文命令（FTP / Telnet / POP3 / IMAP / SMTP / Redis） ---- */
    for (const s of streams.values()) {
      const ports = [s.sport, s.dport];
      const has = (...ps) => ps.some((x) => ports.includes(x));
      const firstSrcIsClient = s.sport > s.dport;
      const clientIp = (firstSrcIsClient ? s.src : s.dst) || "";
      const c2 = intelClean(s.pieces.c2s.subarray(0, 200000));
      const s2 = intelClean(s.pieces.s2c.subarray(0, 200000));
      const combined = c2 + "\n" + s2;
      // 按抓包时间顺序拼接双向载荷：Telnet 的「提示 → 输入 → 密码提示 → 输入」必须按真实先后读
      const chrono = s.packets.map(({ d }) => (d && d.payload ? intelClean(d.payload) : "")).join("");
      addFlag(combined + "\n" + chrono);
      // FTP / POP3
      if (has(21, 110)) {
        let user = "";
        for (const line of combined.split(/\r?\n/)) {
          const u = line.match(/^\s*USER\s+(.+?)\s*$/i);
          if (u) user = u[1];
          const p = line.match(/^\s*PASS\s+(.+?)\s*$/i);
          if (p) addCred({ type: has(21) ? "FTP" : "POP3", user, pass: p[1], where: s.key, src: clientIp, status: 0, extra: "" });
        }
      }
      // Telnet（23）或文本里出现明确提示：用时间序文本，避免把 prompt 和下一次输入拼错
      if (has(23) || /login\s*[:：]/i.test(chrono)) {
        const mU = chrono.match(/(?:login|username)\s*[:：]\s*([^\r\n]*)/i);
        const mP = chrono.match(/password\s*[:：]\s*([^\r\n]*)/i);
        if (mU || mP) {
          let user = mU ? mU[1].replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "").trim().split(/\s+/)[0] : "";
          let pass = mP ? mP[1].trim().split(/\s+/)[0] : "";
          if (user || pass) addCred({ type: has(23) ? "Telnet" : "明文登录", user, pass, where: s.key, src: clientIp, status: 0, extra: "" });
        }
      }
      // IMAP LOGIN（同行三参数：tag LOGIN user pass）
      for (const m of combined.matchAll(/(?:^|\r?\n)[A-Za-z0-9.]{1,12}[ \t]+LOGIN[ \t]+(\S+)[ \t]+(\S+)[ \t]*(?=\r?\n|$)/gi)) {
        addCred({ type: "IMAP", user: m[1].replace(/^"|"$/g, ""), pass: m[2].replace(/^"|"$/g, ""), where: s.key, src: clientIp, status: 0, extra: "" });
      }
      // SMTP AUTH PLAIN / LOGIN
      for (const m of combined.matchAll(/AUTH\s+PLAIN\s+([A-Za-z0-9+/=]+)/gi)) {
        const t = bytesStr(intelB64Bytes(m[1]));
        const ps = t.split("\u0000");
        if (ps.length >= 3) addCred({ type: "SMTP AUTH PLAIN", user: ps[ps.length - 2], pass: ps[ps.length - 1], where: s.key, src: clientIp, status: 0, extra: "" });
      }
      if (/AUTH\s+LOGIN/i.test(combined)) {
        const lines = combined.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
        const idx = lines.findIndex((x) => /AUTH\s+LOGIN/i.test(x));
        if (idx >= 0) {
          const u = lines[idx + 1] && /^[A-Za-z0-9+/=]{4,}$/.test(lines[idx + 1]) ? bytesStr(intelB64Bytes(lines[idx + 1])) : "";
          const p = lines[idx + 2] && /^[A-Za-z0-9+/=]{4,}$/.test(lines[idx + 2]) ? bytesStr(intelB64Bytes(lines[idx + 2])) : "";
          if (u || p) addCred({ type: "SMTP AUTH LOGIN", user: u, pass: p, where: s.key, src: clientIp, status: 0, extra: "" });
        }
      }
      // Redis AUTH
      if (has(6379) || /(?:^|\r?\n)AUTH\s+/i.test(combined)) {
        const m = combined.match(/AUTH\r?\n\$\d+\r?\n([^\r\n]+)/i) || combined.match(/(?:^|\r?\n)AUTH\s+([^\s\r\n]+)/i);
        if (m) addCred({ type: "Redis AUTH", user: "", pass: m[1], where: s.key, src: clientIp, status: 0, extra: "" });
      }
      // 明文命令关键字（Telnet shell / Redis keys / 自定义）
      if (has(23)) {
        for (const line of combined.split(/\r?\n/)) {
          const t = line.trim();
          if (t.length > 2 && t.length < 300 && /^(?:cat|ls|id|whoami|uname|pwd|cd|wget|curl|nc|bash|sh|chmod|rm|ps|ifconfig|ip|ping|flag|find|grep|python|perl)\b/i.test(t)) {
            if (cmdRecords.length < 60 && !cmdRecords.some((c) => c.cmd === t)) cmdRecords.push({ cmd: t, src: clientIp, url: "Telnet", out: "" });
          }
        }
      }
    }

    /* ---- 3) 扫描 / 爆破行为 ---- */
    for (const [k, g] of attemptGroups) {
      if ((g.passes.size >= 5 || g.count >= 8) && g.passes.size > 1) {
        addAttack("口令爆破 / 撞库", `${g.src} → ${g.path}：${g.count} 次 / ${g.passes.size} 个不同口令`);
        addTool("疑似口令爆破（Hydra / Burp Intruder / 自写脚本）", "口令爆破", `${g.src} 对 ${g.path} 提交 ${g.count} 次，候选口令 ${[...g.passes].slice(0, 10).join(", ")}`);
        noteSet.add(`爆破目标 ${g.path}（来源 ${g.src}，${g.count} 次尝试，${g.passes.size} 个口令${g.ok ? "，疑似已成功" : ""}）`);
      }
    }
    // 同一来源大量 404 路径
    const src404 = new Map(), srcAll = new Map();
    for (const u of urlMap.values()) {
      for (const ip of u.srcs) {
        srcAll.set(ip, (srcAll.get(ip) || 0) + 1);
        if (u.statuses.has(404)) src404.set(ip, (src404.get(ip) || 0) + 1);
      }
    }
    for (const [ip, n404] of src404) {
      if (n404 >= 10) {
        addAttack("目录 / 路径枚举", `${ip} 触发 ${n404} 个不同的 404 路径`);
        addTool("目录扫描工具（dirsearch / 御剑 / 自写脚本）", "目录 / 路径爆破", `${ip} 的 404 路径 ${n404} 条`);
      }
    }

    /* ---- 4) DNS / TLS / 主机 / 非 HTTP 端口 ---- */
    for (const { d } of decoded) {
      if (d.proto === "UDP" && (d.sport === 53 || d.dport === 53)) {
        const q = dnsName(d.payload);
        if (q && q.isQuery && q.name) dnsNames.set(q.name, (dnsNames.get(q.name) || 0) + 1);
      }
    }
    const longDns = [...dnsNames.keys()].filter((n) => n.split(".")[0].length > 30);
    if (longDns.length >= 8) addAttack("DNS 隧道嫌疑", `${longDns.length} 个超长子域，例：${longDns[0].slice(0, 100)}`);

    const snis = new Set();
    for (const s of streams.values()) {
      const buf = concatBytes(s.pieces.c2s, s.pieces.s2c);
      if (buf.length < 6) continue;
      let hasTls = false;
      for (let i = 0; i + 5 < Math.min(buf.length, 2048); i++) {
        if (buf[i] === 22 && buf[i + 1] === 3 && buf[i + 2] <= 4) { hasTls = true; break; }
      }
      if (!hasTls) continue;
      const t = parseTlsStream(buf.subarray(0, Math.min(buf.length, 65536)));
      if (t.client && t.client.sni) snis.add(t.client.sni);
      for (const c of t.certs || []) if (c.cn) snis.add(c.cn);
    }

    const hostMap = new Map();
    for (const { pkt, d } of decoded) {
      if (!d || !d.src) continue;
      const len = pkt.origLen || pkt.data.length;
      for (const [ip, sp, dp] of [[d.src, d.sport, d.dport], [d.dst, d.dport, d.sport]]) {
        if (!ip) continue;
        if (!hostMap.has(ip)) hostMap.set(ip, { ip, pkts: 0, bytes: 0, ports: new Set() });
        const h = hostMap.get(ip);
        h.pkts++; h.bytes += len;
        if (sp && sp < 65536) h.ports.add(sp);
      }
    }
    const hosts = [...hostMap.values()].sort((a, b) => b.bytes - a.bytes);

    /* ---- 汇总评级 ---- */
    let score = 0;
    const verdictBits = [];
    if (attackMap.has("WebShell 通信") || attackMap.has("疑似 WebShell 落地/访问") || [...toolMap.values()].some((t) => /WebShell/.test(t.kind))) { score += 4; verdictBits.push("WebShell 通信"); }
    if (attackMap.has("SQL 注入") || attackMap.has("XSS 跨站脚本") || attackMap.has("路径穿越 / 文件包含") || attackMap.has("命令注入")) { score += 2; verdictBits.push("主动攻击载荷"); }
    if (credMap.size) { score += 2; verdictBits.push(`明文口令 ${credMap.size} 组`); }
    if (attackMap.has("口令爆破 / 撞库")) { score += 2; verdictBits.push("口令爆破"); }
    if ([...toolMap.values()].some((t) => /sqlmap|Nmap|Masscan|Nikto|Nuclei|xray|AWVS|Nessus|Hydra|Metasploit|Cobalt/i.test(t.name))) { score += 2; verdictBits.push("扫描/利用工具"); }
    if ([...pathMap.values()].some((x) => x.kinds.has("敏感文件 / 路径穿越"))) { score += 1; verdictBits.push("敏感路径访问"); }
    if (flagSet.size) { score += 1; verdictBits.push("发现 flag"); }
    if ([...urlMap.values()].some((u) => u.statuses.has(404))) { score += 1; }
    const verdict = score >= 5 ? "★★★ 高危（高度疑似攻击流量）" : score >= 2 ? "★★ 可疑（存在攻击或敏感痕迹）" : "★ 常规（未见明显攻击行为）";

    /* ---- 渲染 ---- */
    const short = (s, n = 180) => { const t = String(s).replace(/\s+/g, " ").trim(); return t.length > n ? t.slice(0, n) + "…" : t; };
    const lines = [];
    const t0 = cap.packets[0]?.ts || 0, t1 = cap.packets[cap.packets.length - 1]?.ts || 0;
    lines.push(`流量情报速览：${ctx.name || ""}　${fmtSize(bytes.length)}　${cap.format} / 链路 ${cap.linktype}`);
    lines.push(`总评：${verdict}${verdictBits.length ? "　依据：" + [...new Set(verdictBits)].join("、") : ""}`);
    lines.push(`概览：包数 ${cap.packets.length}　时间 ${fmtTime(t0)} ~ ${fmtTime(t1)}（${((t1 - t0) / 1000).toFixed(1)}s）　主机 ${hostMap.size}　TCP 流 ${streams.size}　网址 ${urlMap.size} 个　明文凭据 ${credMap.size} 组　工具指纹 ${toolMap.size} 个`);

    // 一、网址
    let urls = [...urlMap.values()];
    if (!showAll) urls = urls.filter((u) => ![...u.tags].every((t) => t === "静态资源"));
    urls.sort((a, b) => {
      const ra = Math.max(...[...a.tags].map((t) => t.includes("WebShell") || t.includes("注入") || t.includes("穿越") || t.includes("命令") || t.includes("敏感") ? 3 : /登录|上传|后台/.test(t) ? 2 : t === "静态资源" ? 0 : 1));
      const rb = Math.max(...[...b.tags].map((t) => t.includes("WebShell") || t.includes("注入") || t.includes("穿越") || t.includes("命令") || t.includes("敏感") ? 3 : /登录|上传|后台/.test(t) ? 2 : t === "静态资源" ? 0 : 1));
      return rb - ra || b.count - a.count;
    });
    lines.push("", `【一】访问网址及含义（${urls.length} 个${showAll ? "" : "，已隐藏纯静态资源；参数 all=true 看全部"}）`);
    if (!urls.length) lines.push("  未提取到 HTTP 明文网址（可能全为 TLS；可用「TLS 指纹与证书」看 SNI）");
    for (const u of urls.slice(0, max)) {
      const st = u.statuses.size ? `  ← ${[...u.statuses].join("/")}` : "";
      const srcs = [...u.srcs].slice(0, 3).join(",");
      lines.push(`  [${[...u.tags].join(" / ")}] ${u.method} ${short(u.fullUrl, 220)}${st}  ×${u.count}${srcs ? "  源 " + srcs : ""}`);
      if (u.samples.length) lines.push(`      参数：${u.samples.map((x) => short(x, 150)).join("  ;  ")}`);
    }
    if (urls.length > max) lines.push(`  … 还有 ${urls.length - max} 个（调大 max 查看）`);

    // 二、文件路径
    const paths = [...pathMap.values()].sort((a, b) => {
      const rank = (x) => x.kinds.has("WebShell 地址") ? 5 : x.kinds.has("敏感文件 / 路径穿越") ? 4 : x.kinds.has("上传文件名") ? 3 : x.kinds.has("载荷 / 回显中提及") ? 3 : x.kinds.has("响应下载文件名") ? 2 : 1;
      return rank(b) - rank(a) || b.count - a.count;
    });
    lines.push("", `【二】入侵 / 涉及的文件地址（${paths.length} 处）`);
    if (!paths.length) lines.push("  未提取到文件路径（没有 HTTP 路径、上传文件名或命令回显路径）");
    for (const x of paths.slice(0, max)) {
      const mark = x.kinds.has("WebShell 地址") || x.kinds.has("敏感文件 / 路径穿越") || x.kinds.has("载荷 / 回显中提及") ? "★" : "·";
      lines.push(`  ${mark} ${short(x.path, 200)}  [${[...x.kinds].join(" / ")}]  ×${x.count}${x.detail ? "  " + short(x.detail, 80) : ""}`);
    }
    if (paths.length > max) lines.push(`  … 还有 ${paths.length - max} 处`);

    // 三、工具
    const tools = [...toolMap.values()].sort((a, b) => b.count - a.count);
    const attacks = [...attackMap.values()].sort((a, b) => b.count - a.count);
    lines.push("", `【三】入侵工具 / 攻击手法（工具 ${tools.length} 个，手法 ${attacks.length} 类）`);
    if (!tools.length && !attacks.length) lines.push("  未命中已知工具 UA / 载荷指纹（可能是自研脚本或正常业务）");
    for (const t of tools.slice(0, 12)) {
      lines.push(`  ★ ${t.name}（${t.kind}） ×${t.count}${t.evidence.size ? "  证据：" + [...t.evidence].map((x) => short(x, 100)).join("；") : ""}`);
    }
    for (const a of attacks.slice(0, 12)) {
      lines.push(`  · ${a.label} ×${a.count}${a.evidence.size ? "  例：" + [...a.evidence].map((x) => short(x, 90)).join("；") : ""}`);
    }
    if (noteSet.size) lines.push("  " + [...noteSet].slice(0, 8).join("；"));

    // 四、口令
    const creds = [...credMap.values()].sort((a, b) => {
      const rank = (c) => /HTTP Basic/.test(c.type) ? 3 : /Telnet|FTP|SMTP|IMAP|Redis/.test(c.type) ? 3 : 2;
      return rank(b) - rank(a) || b.count - a.count;
    });
    lines.push("", `【四】口令 / 凭据（${creds.length} 组）`);
    if (!creds.length) lines.push("  未发现明文口令（检查是否全走 TLS，或仅 Cookie/Token）");
    for (const c of creds.slice(0, max)) {
      const u = c.user ? `用户 ${c.user}` : "用户 (空)";
      const p = c.pass ? `口令 ${c.pass}` : "口令 (空)";
      lines.push(`  ★ [${c.type}] ${u}  ${p}${c.status ? `  响应 ${c.status}` : ""}${c.extra ? `  ${c.extra}` : ""}`);
      lines.push(`      位置：${short(c.where, 180)}${c.src ? "  来源 " + c.src : ""}${c.count > 1 ? `  ×${c.count}` : ""}`);
    }
    if (tokenSet.size) lines.push("  Token：" + [...tokenSet].slice(0, 6).join(" | "));
    if (cookieSet.size) lines.push("  Cookie/会话：" + [...cookieSet].slice(0, 8).join(" | "));

    // 五、更多
    lines.push("", "【五】更多情报");
    if (flagSet.size) lines.push(`  ★ Flag（${flagSet.size} 个）：${[...flagSet].join("  |  ")}`);
    if (cmdRecords.length) {
      const uniq = [];
      const seen = new Set();
      for (const c of cmdRecords) {
        const k = c.src + "|" + c.cmd;
        if (seen.has(k)) continue; seen.add(k); uniq.push(c);
      }
      lines.push(`  ★ 命令 / 执行参数（${uniq.length} 条）：`);
      for (const c of uniq.slice(0, 12)) {
        lines.push(`      $ ${short(c.cmd, 160)}${c.out ? "  → " + short(c.out, 160) : ""}  （${short(c.url, 60)}${c.src ? " / " + c.src : ""}）`);
      }
    }
    if (fileSet.size) lines.push(`  下载 / 文档：${[...fileSet].slice(0, 12).join("、")}`);
    for (const x of paths.filter((y) => y.kinds.has("上传文件名")).slice(0, 8)) lines.push(`  上传文件：${short(x.path, 120)}`);
    if (dnsNames.size) {
      const dn = [...dnsNames.entries()].sort((a, b) => b[1] - a[1]);
      lines.push(`  DNS 查询：${dnsNames.size} 个域名${longDns.length ? `（其中 ${longDns.length} 个超长子域，疑似隧道）` : ""}：${dn.slice(0, 6).map(([n, c]) => `${n}${c > 1 ? "×" + c : ""}`).join("、")}`);
    }
    if (snis.size) lines.push(`  TLS SNI / 证书域名：${[...snis].slice(0, 10).join("、")}`);
    if (hosts.length) {
      lines.push("  主要主机：" + hosts.slice(0, 8).map((h) => `${h.ip}(${h.pkts}包/${fmtSize(h.bytes)}${h.ports.size ? "/端口 " + [...h.ports].slice(0, 6).join(",") : ""})`).join("  "));
    }
    const notes = [];
    if (attackMap.has("口令爆破 / 撞库")) notes.push("已发现疑似口令爆破，成功凭据可能已在第四部分");
    if ([...urlMap.values()].some((u) => [...u.tags].some((t) => t.includes("WebShell")))) notes.push("存在 WebShell 地址/通信，建议看「WebShell 流量解密」或「HTTP 对象提取」");
    if (flagSet.size) notes.push("flag 已直接出现，可直接提交");
    if (notes.length) lines.push("  → " + notes.join("；"));

    if (p.all || (!urls.length && !paths.length && !creds.length && !tools.length && !attacks.length)) {
      lines.push("", "提示：若怀疑是加密 WebShell / TLS，可用「WebShell 流量识别」「TLS 指纹与证书」；需要正文原样导出用「传输对象导出」。");
    }
    return { text: lines.join("\n") };
  },
});


/* ================= 9. 一把梭 ================= */
register({
  id: "pcap-autopilot",
  cat: "traffic",
  name: "流量一把梭（自动分流）",
  desc: "一次跑完情报速览（网址/文件/工具/口令）、主机画像、明文协议、HTTP 对象、DNS 隧道、ICMP、USB、TLS 元数据，按「有货」程度排序给结论与下一步。",
  tags: ["hot"],
  kind: "file",
  params: [],
  runFile: async (bytes, p, ctx) => {
    const cap = parseCapture(bytes);
    const { streams, decoded } = buildStreams(cap.packets, cap.linktype);
    const findings = [];
    const add = (score, title, detail) => findings.push({ score, title, detail });

    // 情报速览（pcap-intel）：把网址含义 / 文件地址 / 工具 / 口令直接并进一把梭，避免只给协议计数
    let intelBody = "";
    try {
      const intelOp = getOp("pcap-intel");
      if (intelOp) {
        const r = await intelOp.runFile(bytes, { max: 8, all: false }, ctx);
        const its = String((r && r.text) || "").split("\n");
        if (its.length > 2) {
          const verdict = its.find((x) => x.startsWith("总评：")) || "";
          const cut = its.findIndex((x) => x.startsWith("提示：") && /WebShell|TLS/.test(x));
          intelBody = its.slice(1, cut > 0 ? cut : undefined).join("\n").trim();
          const v = verdict.replace(/^总评：/, "");
          if (/★★★/.test(verdict)) add(10, "情报速览", v);
          else if (/★★/.test(verdict)) add(5, "情报速览", v);
          else add(1, "情报速览", v || "未见明显攻击痕迹");
        }
      }
    } catch (e) { /* 情报速览失败不影响分流结论 */ }

    // 协议分布
    const proto = new Map();
    const hosts = new Set();
    for (const { d } of decoded) {
      proto.set(d.proto, (proto.get(d.proto) || 0) + 1);
      if (d.src) hosts.add(d.src);
      if (d.dst) hosts.add(d.dst);
    }
    const t0 = cap.packets[0]?.ts || 0, t1 = cap.packets[cap.packets.length - 1]?.ts || 0;
    add(0, "总览", `${cap.format} 链路 ${cap.linktype}　${cap.packets.length} 包　${hosts.size} 主机　${((t1 - t0) / 1000).toFixed(1)}s　协议 ${[...proto.entries()].sort((a, b) => b[1] - a[1]).map(([k, v]) => k + ":" + v).join(" ")}`);

    // HTTP
    let httpN = 0, httpBytes = 0, dyn = [];
    for (const s of streams.values()) {
      for (const dir of ["c2s", "s2c"]) {
        const buf = s.pieces[dir];
        if (!buf.length || buf.length < 16) continue;
        const msgs = httpMessages(buf);
        for (const m of msgs) {
          httpN++;
          httpBytes += m.body.length;
          if (m.kind === "req" && /\.(php|jsp|asp|aspx|cgi)(\?|$)/i.test(m.path)) dyn.push(`${m.method} ${m.path}`);
        }
      }
    }
    if (httpN) add(6, "明文 HTTP", `${httpN} 条消息，正文合计 ${fmtSize(httpBytes)}${dyn.length ? `；动态脚本请求 ${dyn.length} 条：${dyn.slice(0, 5).join(" , ")}` : ""}`);

    // 明文凭据
    let creds = 0;
    for (const s of streams.values()) {
      const ports = [s.dport, s.sport];
      if (!ports.some((x) => [21, 23, 25, 110, 143, 587, 6379].includes(x))) continue;
      const t = ascii(s.pieces.c2s.subarray(0, 8192));
      if (/(USER |PASS |AUTH PLAIN|LOGIN |MAIL FROM)/i.test(t)) creds++;
    }
    if (creds) add(7, "明文凭据", `${creds} 条会话含 USER/PASS/AUTH/MAIL → 用「明文协议凭据」提取`);

    // DNS
    let dq = 0;
    const subLen = [];
    for (const { d } of decoded) {
      if (d.proto !== "UDP" || !(d.sport === 53 || d.dport === 53)) continue;
      const n = dnsName(d.payload);
      if (n && n.isQuery && n.labels.length) { dq++; subLen.push(n.labels[0].length); }
    }
    if (dq) {
      const long = subLen.filter((x) => x > 30).length;
      if (long > 10) add(8, "DNS 隧道嫌疑", `${dq} 条查询中 ${long} 条首标签 > 30 字符 → 直接跑「DNS 隧道还原」`);
      else add(2, "DNS", `${dq} 条查询，标签长度正常`);
    }

    // ICMP
    const icmp = decoded.filter(({ d }) => d.proto === "ICMP");
    if (icmp.length) {
      const pl = icmp.map(({ d }) => d.payload.length);
      const uniq = new Set(pl).size;
      add(uniq <= 3 ? 6 : 2, "ICMP", `${icmp.length} 个包，载荷长度 ${uniq} 种（${[...new Set(pl)].slice(0, 5).join("/")}）${uniq <= 3 ? " → 长度恒定是隧道特征" : ""}`);
    }

    // USB
    if (cap.linktype === 249) add(5, "USB 抓包", "链路类型 249（USBPcap）→ 键盘用「USB HID 键盘还原」，鼠标用「USB 鼠标轨迹还原」");

    // TLS
    let tls = 0;
    const sni = new Set();
    for (const s of streams.values()) {
      const buf = concatBytes(s.pieces.c2s, s.pieces.s2c);
      if (buf.length < 6) continue;
      for (let i = 0; i + 5 < Math.min(buf.length, 2048); i++) {
        if (buf[i] === 22 && buf[i + 1] === 3 && buf[i + 2] <= 4) { tls++; const t = parseTlsStream(buf); if (t.client?.sni) sni.add(t.client.sni); break; }
      }
    }
    if (tls) add(4, "TLS", `${tls} 条 TLS 会话，SNI ${sni.size} 个：${[...sni].slice(0, 5).join(", ") || "-"}（正文加密，只能做元数据取证）`);

    // 扫描
    const synBySrc = new Map();
    for (const { d } of decoded) {
      if (d.proto !== "TCP" || !(d.flags & 0x02) || (d.flags & 0x10)) continue;
      if (!synBySrc.has(d.src)) synBySrc.set(d.src, new Set());
      synBySrc.get(d.src).add(d.dport);
    }
    const scan = [...synBySrc.entries()].filter(([, s]) => s.size >= 12);
    if (scan.length) add(7, "扫描行为", `${scan.length} 个源触达 ≥12 个端口：${scan.slice(0, 3).map(([ip, s]) => ip + "(" + s.size + ")").join(" ")}`);

    findings.sort((a, b) => b.score - a.score);
    const OPNEXT = { "情报速览": "上方「关键信息速览」已直接列出（要更多条目单独跑「流量情报速览」并调大 max）", "扫描行为": "扫描 / 爆破识别", "明文 HTTP": "HTTP 对象提取（字节级用「传输对象导出」）", "明文凭据": "明文协议凭据", "DNS 隧道嫌疑": "DNS 隧道还原", "ICMP": "ICMP 载荷 / 隧道", "USB 抓包": "USB HID 键盘还原 / USB 鼠标轨迹还原", "TLS": "TLS 指纹与证书" };
    const next = findings.filter((f) => f.score >= 5).map((f) => `  · ${f.title} → ${OPNEXT[f.title] || "见该操作"}`);

    const out = [
      `流量一把梭：${ctx.name || ""}　${fmtSize(bytes.length)}`,
      "",
    ];
    if (intelBody) {
      out.push("━━ 关键信息速览（网址 / 文件 / 工具 / 口令）━━", intelBody, "", "━━ 自动分流结论 ━━");
    }
    out.push(
      ...findings.map((f) => `[${f.score >= 6 ? "★" : f.score >= 4 ? "·" : " "}] ${f.title}：${f.detail}`),
      "",
      next.length ? "建议下一步：\n" + next.join("\n") : "没有明显强特征，建议手工按「套路手册 · 流量分析」逐步过一遍。",
      "",
      "顺序建议：流量情报速览（网址/文件/工具/口令）→ pcap-host 画像 → 明文凭据 → 对象导出 → DNS/ICMP/隐蔽信道 → TLS SNI → WebShell。",
    );
    return { text: out.join("\n") };
  },
});
