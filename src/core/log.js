/*
 * log.js — 日志分析：Web 访问日志统计、攻击特征、时间线、外传行为识别。
 */
import { strBytes, bytesStr, fmtSize, esc } from "./util.js";
import { register } from "./registry.js";

function parseAccessLog(t) {
  const rows = [];
  const lines = t.split(/\r?\n/).filter((l) => l.trim());
  // 通用格式：IP - - [时间] "请求" 状态 大小 "referer" "UA"
  const re = /^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) ([^"]*?) (HTTP\/[\d.]+)?" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?/;
  for (const l of lines) {
    const m = l.match(re);
    if (m) rows.push({ ip: m[1], time: m[2], method: m[3], url: m[4], status: +m[6], size: m[7] === "-" ? 0 : +m[7], ua: m[9] || "", raw: l });
    else {
      // 兜底：抓 IP/状态码
      const ip = (l.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/) || [""])[0];
      const st = l.match(/\s(\d{3})\s/);
      if (ip) rows.push({ ip, time: "", method: "", url: "", status: st ? +st[1] : 0, size: 0, ua: "", raw: l });
    }
  }
  return rows;
}

register({
  id: "log-stats",
  cat: "log",
  name: "Web 日志统计",
  desc: "访问日志（Apache/Nginx 通用格式）→ Top IP、状态码分布、Top URL、扫描器/攻击特征、可疑时间线。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [{ key: "top", label: "Top N", type: "number", default: 15 }],
  runFile: async (bytes, p) => {
    const t = bytesStr(bytes);
    const rows = parseAccessLog(t);
    if (!rows.length) return { text: "没解析出日志行：确认是 access.log（含 IP [时间] \"请求\" 状态）格式。" };
    const cnt = (fn) => {
      const m = new Map();
      for (const r of rows) { const k = fn(r); if (k) m.set(k, (m.get(k) || 0) + 1); }
      return [...m.entries()].sort((a, b) => b[1] - a[1]);
    };
    const top = Number(p.top) || 15;
    const status = cnt((r) => r.status);
    const ips = cnt((r) => r.ip);
    const urls = cnt((r) => r.method + " " + r.url.split("?")[0]);
    const attacks = rows.filter((r) => /(union\s+select|select .* from|sleep\(|benchmark\(|extractvalue|updatexml|\.\.\/|%2e%2e|etc\/passwd|base64_decode|eval\(|assert|phpinfo|\/shell|\/upload|\.php\?|cmd=|whoami|wget |curl |\$\{jndi)/i.test(r.url) || r.status === 404 && /\.php$/.test(r.url));
    const timeRange = (() => {
      const ts = rows.map((r) => Date.parse((r.time || "").replace(/^(\d+)\/(\w+)\/(\d+)/, "$3-$2-$1"))).filter((x) => !isNaN(x));
      if (!ts.length) return "";
      return `${new Date(Math.min(...ts)).toISOString()} ~ ${new Date(Math.max(...ts)).toISOString()}`;
    })();
    const totalSize = rows.reduce((n, r) => n + r.size, 0);
    return {
      text: [
        `日志 ${rows.length} 行　总响应 ${fmtSize(totalSize)}　${timeRange}`,
        "",
        "状态码：",
        ...status.slice(0, 10).map(([k, v]) => `  ${k}  ${v}（${(v / rows.length * 100).toFixed(1)}%）`),
        "",
        `Top IP（${ips.length} 个来源）：`,
        ...ips.slice(0, top).map(([k, v]) => `  ${k}  ${v} 次`),
        "",
        "Top URL：",
        ...urls.slice(0, top).map(([k, v]) => `  ${k}  ${v}`),
        "",
        `可疑请求 ${attacks.length} 条（SQLi / LFI / RCE / webshell 特征）：`,
        ...attacks.slice(0, 30).map((r) => `  ${r.ip} ${r.status} ${r.method} ${r.url.slice(0, 120)}`),
        "",
        attacks.length ? "→ 把可疑 URL 与参数丢进「URL 解码」「Base64」看是否有编码载荷；再看回包（日志里若有响应大小突增 = 外传）。" : "",
      ].join("\n"),
    };
  },
});

register({
  id: "log-timeline",
  cat: "log",
  name: "日志时间线 / 分帧外传",
  desc: "按时间排序关键事件，识别「等间隔小包」「突发大量请求」等自动化外传节奏，输出可粘进 WP 的时间线。",
  kind: "file",
  params: [
    { key: "ip", label: "聚焦 IP（空=全部）", type: "text", default: "" },
    { key: "gap", label: "间隔阈值（秒，判自动化）", type: "number", default: 60 },
  ],
  runFile: async (bytes, p) => {
    const rows = parseAccessLog(bytesStr(bytes));
    let list = rows.map((r) => ({ ...r, ts: Date.parse((r.time || "").replace(/^(\d+)\/(\w+)\/(\d+)/, "$3-$2-$1")) })).filter((r) => !isNaN(r.ts));
    if (p.ip) list = list.filter((r) => r.ip === p.ip);
    list.sort((a, b) => a.ts - b.ts);
    const gaps = [];
    for (let i = 1; i < list.length; i++) gaps.push((list[i].ts - list[i - 1].ts) / 1000);
    const avg = gaps.length ? gaps.reduce((a, b) => a + b, 0) / gaps.length : 0;
    const reg = gaps.filter((g) => Math.abs(g - avg) < 1).length;
    const rows2 = list.slice(0, 300).map((r) => `${new Date(r.ts).toISOString().slice(11, 19)} ${r.ip} ${r.method} ${r.url.slice(0, 90)} ${r.status}`);
    return {
      text: [
        `事件 ${list.length} 条　平均间隔 ${avg.toFixed(1)}s　接近平均值的次数 ${reg}/${gaps.length}${reg / Math.max(gaps.length, 1) > 0.6 && avg < Number(p.gap) ? " → 强烈提示脚本/定时任务" : ""}`,
        "",
        ...rows2,
      ].join("\n"),
    };
  },
});
