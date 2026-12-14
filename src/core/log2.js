/*
 * log2.js — 日志分析增强：格式归一化、认证日志（SSH/systemd）、攻击链重建、
 *           时间桶直方图、UA 指纹、上传/落地/外传识别、JSON 日志聚合。
 *
 * 设计原则：先归一化成同一结构，再做判定；每种判定都给出「依据」而不是只给结论。
 */
import { register } from "./registry.js";
import { bytesStr, fmtSize } from "./util.js";

const MON = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

function parseNginxTs(s) {
  const m = s.match(/(\d{1,2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s*([+-]\d{4}))?/);
  if (!m) return NaN;
  const [, d, mon, y, hh, mm, ss, tz] = m;
  const iso = `${y}-${String(MON[mon] + 1).padStart(2, "0")}-${String(d).padStart(2, "0")}T${hh}:${mm}:${ss}${tz ? tz.slice(0, 3) + ":" + tz.slice(3) : "Z"}`;
  return Date.parse(iso);
}

function parseAnyTs(s) {
  if (!s) return NaN;
  let v = Date.parse(s);
  if (!isNaN(v)) return v;
  v = parseNginxTs(s);
  if (!isNaN(v)) return v;
  const m = s.match(/(\d{4})[-/](\d{2})[-/](\d{2})[ T](\d{2}):(\d{2}):(\d{2})/);
  if (m) return Date.parse(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`);
  return NaN;
}

const NGINX_RE = /^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) ([^"]*?) (HTTP\/[\d.]+)?" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?/;
const SYSLOG_RE = /^([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (\S+) ([^:\[]+)(?:\[(\d+)\])?: (.*)$/;
const AUTH_HINTS = ["Failed password", "Accepted password", "Accepted publickey", "Invalid user", "authentication failure",
  "Connection closed by authenticating user", "pam_unix", "session opened", "session closed", "Failed publickey",
  "maximum authentication attempts", "error: PAM", "Disconnected from authenticating"];

export function parseLogs(text) {
  const lines = text.split(/\r?\n/);
  const rows = [];
  let format = "unknown";
  let iisFields = null;
  let jsonCount = 0, nginxCount = 0, syslogCount = 0;

  for (const raw of lines) {
    const line = raw.trimEnd();
    if (!line) continue;
    if (line.startsWith("#Fields:")) { iisFields = line.replace("#Fields:", "").trim().split(/\s+/); format = "IIS W3C"; continue; }
    if (line.startsWith("#")) continue;

    // JSON lines
    if (line[0] === "{" && line.endsWith("}")) {
      try {
        const o = JSON.parse(line);
        jsonCount++;
        const pick = (keys) => { for (const k of keys) { if (o[k] !== undefined) return o[k]; } return undefined; };
        const ts = parseAnyTs(String(pick(["time", "timestamp", "@timestamp", "ts", "date"]) || ""));
        rows.push({
          kind: "json", ts, raw: line,
          ip: String(pick(["ip", "remote_addr", "client_ip", "src_ip", "source_ip", "host"]) || ""),
          method: String(pick(["method", "request_method", "verb"]) || ""),
          url: String(pick(["url", "uri", "path", "request_uri", "request"]) || ""),
          status: Number(pick(["status", "status_code", "code"]) || 0) || 0,
          size: Number(pick(["size", "bytes", "body_bytes_sent", "length"]) || 0) || 0,
          ua: String(pick(["user_agent", "ua", "http_user_agent"]) || ""),
          level: String(pick(["level", "severity", "loglevel"]) || ""),
          msg: String(pick(["msg", "message", "log"]) || ""),
        });
        continue;
      } catch { /* 继续按文本处理 */ }
    }

    let m = line.match(NGINX_RE);
    if (m) {
      nginxCount++;
      rows.push({
        kind: "access", ts: parseNginxTs(m[2]), raw: line,
        ip: m[1], method: m[3], url: m[4], status: Number(m[6]),
        size: m[7] === "-" ? 0 : Number(m[7]), ref: m[8] || "", ua: m[9] || "",
      });
      continue;
    }

    // IIS W3C
    if (iisFields && /^\d{4}-\d{2}-\d{2} /.test(line)) {
      const parts = line.split(/\s+/);
      const get = (name) => { const idx = iisFields.indexOf(name); return idx >= 0 ? parts[idx] : undefined; };
      const date = get("date"), time = get("time");
      rows.push({
        kind: "access", ts: parseAnyTs(`${date}T${time}`), raw: line,
        ip: get("c-ip") || "", method: get("cs-method") || "",
        url: (get("cs-uri-stem") || "") + (get("cs-uri-query") && get("cs-uri-query") !== "-" ? "?" + get("cs-uri-query") : ""),
        status: Number(get("sc-status") || 0),
        size: Number(get("sc-bytes") || 0) || 0,
        ua: (get("cs(User-Agent)") || "").replace(/\+/g, " "),
      });
      continue;
    }

    m = line.match(SYSLOG_RE);
    if (m) {
      syslogCount++;
      const y = new Date().getFullYear();
      const ts = Date.parse(`${y} ${m[1].replace(/\s+/, " ")} `.trim().replace(/^(\w{3}) (\d+)/, "$1 $2,")) || parseAnyTs(`${y} ${m[1]}`);
      rows.push({
        kind: "syslog", ts, raw: line, host: m[2], proc: m[3], pid: m[4] || "", msg: m[5],
        ip: (m[5].match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/) || [""])[0],
      });
      continue;
    }

    // 兜底
    const ip = (line.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/) || [""])[0];
    const st = line.match(/\s(\d{3})\s/);
    const ua = (line.match(/"([^"]*Mozilla[^"]*)"/) || [])[1] || "";
    if (ip || st) rows.push({ kind: "loose", ts: parseAnyTs((line.match(/\[([^\]]+)\]/) || [])[1] || ""), raw: line, ip, method: "", url: "", status: st ? Number(st[1]) : 0, size: 0, ua });
  }

  if (format === "unknown") {
    if (nginxCount >= jsonCount && nginxCount >= syslogCount && nginxCount) format = "Nginx/Apache 通用访问日志";
    else if (jsonCount) format = "JSON lines";
    else if (syslogCount) format = "syslog";
  }
  return { format, rows, stats: { nginxCount, jsonCount, syslogCount, iis: !!iisFields } };
}

/* ---------- 判定规则 ---------- */
const RULES = [
  { id: "sqli", name: "SQL 注入", re: /(union\s*(?:all\s*)?select|information_schema|sleep\s*\(|benchmark\s*\(|extractvalue\s*\(|updatexml\s*\(|'\s*or\s*'?1'?\s*=\s*'?1|and\s+1\s*=\s*1|--\s|\/\*!)/i },
  { id: "lfi", name: "路径穿越 / 文件包含", re: /(\.\.[\/\\]|%2e%2e%2f|%252e|\/etc\/passwd|\/proc\/self|php:\/\/filter|file:\/\/|c:\\windows\\win\.ini)/i },
  { id: "rce", name: "命令执行", re: /(cmd=|exec=|system\s*\(|passthru|shell_exec|popen|\$\{jndi:|\/bin\/sh|cmd\.exe|\bwhoami\b|\bwget\s+http|\bcurl\s+http)/i },
  { id: "xss", name: "XSS 探测", re: /(<script|onerror\s*=|onload\s*=|javascript:|alert\s*\(|document\.cookie)/i },
  { id: "ssrf", name: "SSRF 探测", re: /(=(https?|gopher|dict|file):\/\/|169\.254\.169\.254|127\.0\.0\.1:|metadata\.google)/i },
  { id: "upload", name: "上传行为", re: /(multipart\/form-data|\/upload|\/uploads|\.php\.|\.jsp\.|\.asp;|filename=)/i },
  { id: "log4j", name: "Log4Shell", re: /\$\{jndi:(ldap|rmi|dns|http)/i },
  { id: "deser", name: "反序列化探测", re: /(rO0AB|aced0005|java\.lang\.|ysoserial|O:\d+:"|__reduce__|pickle)/i },
];

const SCANNER_UA = [
  [/sqlmap/i, "sqlmap"], [/nikto/i, "Nikto"], [/nmap|masscan|zmap/i, "端口扫描器"], [/dirsearch|gobuster|feroxbuster|dirbuster/i, "目录扫描器"],
  [/nuclei|pocsuite|xray|awvs|acunetix|appscan|w3af|zgrab/i, "漏洞扫描器"], [/python-requests|python-urllib|aiohttp|httpx/i, "脚本 (Python)"],
  [/go-http-client|golang/i, "脚本 (Go)"], [/curl\//i, "curl"], [/wget/i, "wget"], [/java\/|okhttp|apache-httpclient/i, "脚本 (Java)"],
  [/^-$|^$/, "无 UA"], [/zgrab|zgrab2/i, "zgrab"],
];

function uaTag(ua) {
  if (!ua || ua === "-") return "空 UA";
  for (const [re, name] of SCANNER_UA) if (re.test(ua)) return name;
  if (/bot|crawler|spider|slurp/i.test(ua)) return "爬虫";
  if (/Mozilla\/5\.0.*(Chrome|Firefox|Safari|Edg)/i.test(ua)) return "真实浏览器";
  return "其他";
}

/* ================= 1. 格式归一化 ================= */
register({
  id: "log-format",
  cat: "log",
  name: "日志格式识别 / 归一化",
  desc: "自动识别 Nginx/Apache、IIS W3C、syslog、JSON lines 与混合格式，输出统一字段表与字段覆盖率。",
  tags: ["hot"],
  kind: "file",
  params: [
    { key: "rows", label: "展示行数", type: "number", default: 20 },
    { key: "where", label: "只看含关键字（空=全部）", type: "text", default: "" },
  ],
  runFile: async (bytes, p) => {
    const text = bytesStr(bytes);
    const { format, rows, stats } = parseLogs(text);
    if (!rows.length) return { text: "没解析出任何行。若不是常见格式，用「日志自定义正则」或先看前 20 行确认结构。" };
    const withTs = rows.filter((r) => !isNaN(r.ts)).length;
    const withIp = rows.filter((r) => r.ip).length;
    const withStatus = rows.filter((r) => r.status).length;
    const cov = (n) => `${((n / rows.length) * 100).toFixed(0)}%`;
    let list = rows;
    if (p.where) { const k = String(p.where).toLowerCase(); list = rows.filter((r) => r.raw.toLowerCase().includes(k)); }
    const show = list.slice(0, Number(p.rows) || 20);
    return {
      text: [
        `识别格式：${format}`,
        `行数 ${rows.length}　带时间 ${cov(withTs)}　带 IP ${cov(withIp)}　带状态码 ${cov(withStatus)}　（access ${stats.nginxCount} / json ${stats.jsonCount} / syslog ${stats.syslogCount}${stats.iis ? " / IIS" : ""}）`,
        "",
        "时间跨度：" + (() => {
          const ts = rows.map((r) => r.ts).filter((x) => !isNaN(x));
          if (!ts.length) return "（无可用时间戳，检查时区或字段）";
          return `${new Date(Math.min(...ts)).toISOString()} ~ ${new Date(Math.max(...ts)).toISOString()}`;
        })(),
        "",
        "归一化字段（前 " + show.length + " 行）：",
        "  时间                  IP               方法   状态   大小      URL",
        "─".repeat(100),
        ...show.map((r) => [
          isNaN(r.ts) ? "--------".padEnd(19) : new Date(r.ts).toISOString().slice(0, 19).padEnd(19),
          (r.ip || "-").padEnd(16),
          (r.method || "-").padEnd(5),
          String(r.status || "-").padEnd(5),
          fmtSize(r.size || 0).padStart(8),
          (r.url || r.msg || r.raw).slice(0, 60),
        ].join(" ")),
        "",
        "提示：字段覆盖率低通常意味着格式混杂（多个 vhost 日志拼在一起）或时区字段缺失。",
      ].join("\n"),
    };
  },
});

/* ================= 2. 认证日志 ================= */
register({
  id: "log-auth",
  cat: "log",
  name: "认证日志分析（SSH / systemd / secure）",
  desc: "统计失败口令、Top 攻击 IP、用户名字典、成功登录与「爆破成功」判定（成功前出现大量失败）。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [
    { key: "top", label: "Top N", type: "number", default: 12 },
    { key: "win", label: "爆破时间窗（分钟）", type: "number", default: 10 },
  ],
  runFile: async (bytes, p) => {
    const text = bytesStr(bytes);
    const lines = text.split(/\r?\n/).filter((l) => l.trim());
    const fails = [], succs = [], others = [];
    for (const l of lines) {
      const m = l.match(SYSLOG_RE);
      const body = m ? m[5] : l;
      const ts = m ? parseAnyTs(`${new Date().getFullYear()} ${m[1]}`) : parseAnyTs((l.match(/^(\S+ \S+ \S+)/) || [])[1] || "");
      const ip = (body.match(/from\s+(\d{1,3}(?:\.\d{1,3}){3})/) || body.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/) || [])[1] || "";
      if (/Failed password for (?:invalid user )?(\S+) from (\S+)/i.test(body)) {
        const mm = body.match(/Failed password for (?:invalid user )?(\S+) from (\S+)/i);
        fails.push({ ts, ip: mm[2], user: mm[1], raw: l });
      } else if (/Accepted (password|publickey) for (\S+) from (\S+)/i.test(body)) {
        const mm = body.match(/Accepted (password|publickey) for (\S+) from (\S+)/i);
        succs.push({ ts, ip: mm[3], user: mm[2], method: mm[1], raw: l });
      } else if (/Invalid user (\S+) from (\S+)/i.test(body)) {
        const mm = body.match(/Invalid user (\S+) from (\S+)/i);
        others.push({ ts, ip: mm[2], user: mm[1], kind: "invalid-user", raw: l });
      } else if (/authentication failure|pam_unix|Connection closed by authenticating/i.test(body)) {
        others.push({ ts, ip, user: ((body.match(/user=(\S+)/) || [])[1]) || "", kind: "pam", raw: l });
      }
    }
    if (!fails.length && !succs.length) {
      return { text: "没有识别到 Failed password / Accepted 行。确认是 /var/log/auth.log、secure 或 journalctl -u ssh 输出。" };
    }
    const top = Number(p.top) || 12;
    const cnt = (arr, fn) => {
      const m = new Map();
      for (const r of arr) { const k = fn(r); if (k) m.set(k, (m.get(k) || 0) + 1); }
      return [...m.entries()].sort((a, b) => b[1] - a[1]);
    };
    const ipFail = cnt(fails, (r) => r.ip);
    const userFail = cnt(fails, (r) => r.user);

    // 爆破成功判定：成功登录前 win 分钟内，同 IP 失败次数
    const win = (Number(p.win) || 10) * 60000;
    const judged = succs.map((s) => {
      const before = fails.filter((f) => f.ip === s.ip && !isNaN(f.ts) && !isNaN(s.ts) && s.ts - f.ts >= 0 && s.ts - f.ts <= win);
      return { ...s, beforeFail: before.length, susers: new Set(before.map((b) => b.user)).size };
    });
    const risky = judged.filter((j) => j.beforeFail >= 5);

    return {
      text: [
        `失败登录 ${fails.length} 次　成功登录 ${succs.length} 次　其他认证事件 ${others.length} 条`,
        "",
        `Top 失败来源 IP（${ipFail.length} 个）：`,
        ...ipFail.slice(0, top).map(([ip, n]) => `  ${ip.padEnd(16)} ${n} 次${n > 20 ? "  ⚠ 高频" : ""}`),
        "",
        `被尝试的用户名（${userFail.length} 个，前 ${top}）：`,
        ...userFail.slice(0, top).map(([u, n]) => `  ${String(u).padEnd(20)} ${n} 次`),
        "",
        `成功登录（${succs.length} 条）：`,
        ...judged.slice(0, 20).map((j) => `  ${isNaN(j.ts) ? "?" : new Date(j.ts).toISOString().slice(0, 19)}  ${j.user} @ ${j.ip} (${j.method})  前 ${Number(p.win)} 分钟失败 ${j.beforeFail} 次`),
        "",
        risky.length
          ? `⚠ 爆破成功嫌疑 ${risky.length} 条：${risky.map((r) => `${r.user}@${r.ip}`).join(", ")}\n  → 该账号应视为失陷；下一步查该 IP 之后的行为（是否登录后 sudo、下载、外连）。`
          : "未发现「大量失败后立即成功」的模式。",
        "",
        "词典特征：用户名集中在 root/admin/test/oracle/git 且数量 < 10 → 定向爆破；用户名几百个且成字典序 → 撞库。",
      ].join("\n"),
    };
  },
});

/* ================= 3. 攻击链重建 ================= */
register({
  id: "log-attack-chain",
  cat: "log",
  name: "攻击链重建（按 IP 分阶段）",
  desc: "按来源 IP 聚合请求并按时间排序，自动标注 侦察→探测→利用→落地→外传 五阶段，输出可直接进 WP 的时间线。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [
    { key: "ip", label: "聚焦 IP（空=自动选最可疑）", type: "text", default: "" },
    { key: "rows", label: "时间线行数", type: "number", default: 40 },
  ],
  runFile: async (bytes, p) => {
    const { rows } = parseLogs(bytesStr(bytes));
    if (!rows.length) return { text: "没解析出日志行。" };
    const byIp = new Map();
    for (const r of rows) {
      const ip = r.ip || "?";
      if (!byIp.has(ip)) byIp.set(ip, []);
      byIp.get(ip).push(r);
    }
    const scoreOf = (list) => {
      let s = 0;
      for (const r of list) {
        const u = (r.url || "") + " " + (r.raw || "");
        for (const rule of RULES) if (rule.re.test(u)) s += 3;
        if (r.status === 404) s += 0.4;
        if (r.status === 200 && /\.(php|jsp|aspx?)$/i.test(r.url || "")) s += 1.2;
        if ((r.ua && uaTag(r.ua) !== "真实浏览器")) s += 0.6;
      }
      return s;
    };
    const ranked = [...byIp.entries()].map(([ip, list]) => ({ ip, list, score: scoreOf(list) })).sort((a, b) => b.score - a.score);
    const pick = p.ip ? ranked.find((x) => x.ip === p.ip) : ranked[0];
    if (!pick) return { text: "指定 IP 没有记录。" };

    const list = pick.list.slice().sort((a, b) => (isNaN(a.ts) ? 0 : a.ts) - (isNaN(b.ts) ? 0 : b.ts));
    const phase = (r) => {
      const u = (r.url || "") + " " + (r.raw || "");
      if (/(cmd=|exec=|system\(|whoami|wget |curl |jndi|\/bin\/sh)/i.test(u)) return "利用";
      if (/(union|select|\.\.\/|etc\/passwd|%00|information_schema)/i.test(u)) return "利用";
      if (/\/upload|filename=|multipart/i.test(u)) return "落地";
      if (r.status === 404 || /\.(bak|zip|git|svn|env|sql)$/i.test(r.url || "")) return "侦察";
      if (r.status === 200 && (r.size || 0) > 50000) return "外传?";
      if ((r.method || "") === "POST") return "探测";
      return "访问";
    };
    const marks = list.map((r) => ({ r, ph: phase(r) }));
    const order = ["侦察", "探测", "利用", "落地", "外传?", "访问"];
    const phases = new Map();
    for (const m of marks) { if (!phases.has(m.ph)) phases.set(m.ph, []); phases.get(m.ph).push(m.r); }

    const attackHits = [];
    for (const r of list) {
      const u = (r.url || "") + " " + (r.raw || "");
      for (const rule of RULES) if (rule.re.test(u)) attackHits.push({ r, rule });
    }
    const uas = new Map();
    for (const r of list) { const t = uaTag(r.ua); uas.set(t, (uas.get(t) || 0) + 1); }

    return {
      text: [
        `聚焦 IP：${pick.ip}（可疑度 ${pick.score.toFixed(1)}，共 ${list.length} 条）`,
        `时间跨度：${(() => {
          const ts = list.map((r) => r.ts).filter((x) => !isNaN(x));
          return ts.length ? `${new Date(Math.min(...ts)).toISOString().slice(0, 19)} ~ ${new Date(Math.max(...ts)).toISOString().slice(0, 19)}` : "无时间戳";
        })()}`,
        `阶段分布：${order.filter((o) => phases.has(o)).map((o) => `${o} ${phases.get(o).length}`).join("　")}`,
        `UA 构成：${[...uas.entries()].map(([k, v]) => `${k} ${v}`).join("　")}`,
        "",
        `命中攻击特征 ${attackHits.length} 条：`,
        ...attackHits.slice(0, 15).map(({ r, rule }) => `  [${rule.name}] ${isNaN(r.ts) ? "?" : new Date(r.ts).toISOString().slice(11, 19)} ${r.method || ""} ${(r.url || "").slice(0, 90)} → ${r.status}`),
        "",
        "时间线：",
        ...marks.slice(0, Number(p.rows) || 40).map(({ r, ph }) => `  ${isNaN(r.ts) ? "--:--:--" : new Date(r.ts).toISOString().slice(11, 19)} [${ph}] ${(r.method || "").padEnd(4)} ${(r.url || r.raw || "").slice(0, 80)}  ${r.status || ""} ${r.size ? fmtSize(r.size) : ""}`),
        "",
        "其他可疑 IP（按可疑度）：",
        ...ranked.slice(1, 6).map((x) => `  ${x.ip.padEnd(16)} 分数 ${x.score.toFixed(1)}　${x.list.length} 条`),
        "",
        "把时间线粘进 WP 时保留 [阶段] 标注，老师/评委能直接看到攻击路径。",
      ].join("\n"),
    };
  },
});

/* ================= 4. 时间桶直方图 ================= */
register({
  id: "log-histogram",
  cat: "log",
  name: "日志时间桶直方图",
  desc: "按分钟/小时分桶统计请求量（可只算 4xx/5xx 或指定 IP），ASCII 柱状图定位爆发点与定时任务节奏。",
  tags: ["forensic"],
  kind: "file",
  params: [
    { key: "unit", label: "分桶粒度", type: "select", default: "auto", options: [
      { value: "auto", label: "自动" }, { value: "min", label: "分钟" }, { value: "hour", label: "小时" }, { value: "day", label: "天" },
    ] },
    { key: "only", label: "只统计", type: "select", default: "all", options: [
      { value: "all", label: "全部" }, { value: "4xx", label: "4xx" }, { value: "5xx", label: "5xx" }, { value: "err", label: "4xx+5xx" },
    ] },
    { key: "ip", label: "限定 IP（空=全部）", type: "text", default: "" },
  ],
  runFile: async (bytes, p) => {
    const { rows } = parseLogs(bytesStr(bytes));
    let list = rows.filter((r) => !isNaN(r.ts));
    if (!list.length) return { text: "没有可用时间戳。" };
    if (p.ip) list = list.filter((r) => r.ip === p.ip);
    if (p.only === "4xx") list = list.filter((r) => r.status >= 400 && r.status < 500);
    else if (p.only === "5xx") list = list.filter((r) => r.status >= 500);
    else if (p.only === "err") list = list.filter((r) => r.status >= 400);
    if (!list.length) return { text: "过滤后没有数据。" };

    const ts = list.map((r) => r.ts);
    const span = Math.max(...ts) - Math.min(...ts);
    const unit = p.unit === "auto" ? (span <= 2 * 3600e3 ? "min" : span <= 72 * 3600e3 ? "hour" : "day") : p.unit;
    const unitMs = unit === "min" ? 60000 : unit === "hour" ? 3600e3 : 86400e3;
    const bucket = (t) => Math.floor(t / unitMs) * unitMs;
    const m = new Map();
    for (const t of ts) m.set(bucket(t), (m.get(bucket(t)) || 0) + 1);
    const keys = [...m.keys()].sort((a, b) => a - b);
    const max = Math.max(...m.values());
    const barW = 46;
    const rows2 = keys.map((k) => {
      const v = m.get(k);
      const n = Math.max(1, Math.round((v / max) * barW));
      const label = unit === "day" ? new Date(k).toISOString().slice(0, 10) : new Date(k).toISOString().slice(5, 16).replace("T", " ");
      return `  ${label}  ${"█".repeat(n)}${v === max ? " ◀ 峰值" : ""} ${v}`;
    });
    // 节奏分析
    const gaps = [];
    for (let i = 1; i < keys.length; i++) gaps.push(keys[i] - keys[i - 1]);
    const avgGap = gaps.length ? gaps.reduce((a, b) => a + b, 0) / gaps.length / 1000 : 0;
    const regular = gaps.filter((g) => Math.abs(g / 1000 - avgGap) <= Math.max(2, avgGap * 0.1)).length;
    return {
      text: [
        `事件 ${list.length} 条　跨度 ${(span / 3600e3).toFixed(2)} 小时　粒度 ${unit}　桶数 ${keys.length}　峰值 ${max}/桶`,
        `平均间隔 ${avgGap.toFixed(0)}s　规律桶占比 ${gaps.length ? ((regular / gaps.length) * 100).toFixed(0) : 0}%${regular / Math.max(gaps.length, 1) > 0.7 ? " → 强规律，疑似定时任务/脚本" : ""}`,
        "",
        ...rows2.slice(0, 200),
        "",
        "读图：孤立高峰 = 人工/一次性攻击；等高等距柱 = 定时任务；阶梯上升 = 爬虫或持续渗透。",
      ].join("\n"),
    };
  },
});

/* ================= 5. UA 指纹 ================= */
register({
  id: "log-ua",
  cat: "log",
  name: "UA 指纹 / 自动化比例",
  desc: "按 UA 归类到 sqlmap/nikto/nuclei/curl/脚本/浏览器，算自动化占比，并列出「空 UA 且高频」的可疑源。",
  tags: ["forensic", "hot"],
  kind: "file",
  params: [{ key: "top", label: "Top N", type: "number", default: 15 }],
  runFile: async (bytes, p) => {
    const { rows } = parseLogs(bytesStr(bytes));
    if (!rows.length) return { text: "没解析出日志行。" };
    const top = Number(p.top) || 15;
    const byTag = new Map(), byUa = new Map();
    for (const r of rows) {
      const t = uaTag(r.ua);
      byTag.set(t, (byTag.get(t) || 0) + 1);
      const k = (r.ua || "(空)").slice(0, 120);
      byUa.set(k, (byUa.get(k) || 0) + 1);
    }
    const auto = [...byTag.entries()].filter(([k]) => k !== "真实浏览器" && k !== "爬虫").reduce((a, [, v]) => a + v, 0);
    const autoPct = (auto / rows.length) * 100;
    // 空 UA 高频 IP
    const emptyIp = new Map();
    for (const r of rows) if (!r.ua || r.ua === "-") emptyIp.set(r.ip, (emptyIp.get(r.ip) || 0) + 1);
    const emptyTop = [...emptyIp.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
    return {
      text: [
        `请求 ${rows.length} 条　自动化/工具合计 ${auto}（${autoPct.toFixed(1)}%）`,
        autoPct > 60 ? "⚠ 自动化占比过高：这份日志本身可能就是扫描或爬虫流量。" : "",
        "",
        "按类别：",
        ...[...byTag.entries()].sort((a, b) => b[1] - a[1]).map(([k, v]) => `  ${k.padEnd(14)} ${String(v).padStart(6)}  ${((v / rows.length) * 100).toFixed(1)}%`),
        "",
        `Top UA 原文（前 ${top}）：`,
        ...[...byUa.entries()].sort((a, b) => b[1] - a[1]).slice(0, top).map(([k, v]) => `  ${String(v).padStart(6)}  ${k}`),
        "",
        emptyTop.length ? `空 UA 的高频来源（伪造/裁剪 UA 常见）：\n${emptyTop.map(([ip, n]) => `  ${ip.padEnd(16)} ${n} 次`).join("\n")}` : "",
        "",
        "注意：UA 可任意伪造，只能作为辅助证据；定案要靠路径模式 + 时序 + 返回码。",
      ].filter(Boolean).join("\n"),
    };
  },
});

/* ================= 6. 上传 / 落地 / 外传 ================= */
register({
  id: "log-upload",
  cat: "log",
  name: "上传 / 落地 / 外传识别",
  desc: "挑出上传请求、脚本落地（200 且写 .php/.jsp）、随后被访问的 webshell、以及超长参数/大响应的外传行为。",
  tags: ["hot", "forensic"],
  kind: "file",
  params: [
    { key: "big", label: "大响应阈值（字节）", type: "number", default: 50000 },
    { key: "longq", label: "长参数阈值（字符）", type: "number", default: 200 },
  ],
  runFile: async (bytes, p) => {
    const { rows } = parseLogs(bytesStr(bytes));
    if (!rows.length) return { text: "没解析出日志行。" };
    const big = Number(p.big) || 50000, longq = Number(p.longq) || 200;
    const uploads = rows.filter((r) => /(\/upload|\/uploads|multipart|filename=|\.php\?.*action=upload)/i.test((r.url || "") + " " + (r.raw || "")));
    const scripts = rows.filter((r) => /\.(php|jsp|aspx?|cgi)(\?|$)/i.test(r.url || "") && r.status === 200);
    const exfil = rows.filter((r) => {
      const q = (r.url || "").split("?")[1] || "";
      return q.length >= longq || (r.size || 0) >= big;
    });
    const bigResp = rows.filter((r) => (r.size || 0) >= big);
    // webshell 访问特征：脚本路径被 POST 且 200，且路径曾在上传后出现
    const shellCand = new Map();
    for (const r of scripts) {
      const key = r.ip + " " + (r.url || "").split("?")[0];
      if (!shellCand.has(key)) shellCand.set(key, { ip: r.ip, url: (r.url || "").split("?")[0], n: 0, posts: 0, size: 0, first: r.ts });
      const e = shellCand.get(key);
      e.n++;
      if (r.method === "POST") e.posts++;
      e.size = Math.max(e.size, r.size || 0);
    }
    const repeat = [...shellCand.values()].filter((e) => e.n >= 3).sort((a, b) => b.n - a.n);

    return {
      text: [
        `上传类请求 ${uploads.length} 条　脚本 200 响应 ${scripts.length} 条　大响应(≥${fmtSize(big)}) ${bigResp.length} 条　长参数(≥${longq}) ${exfil.length} 条`,
        "",
        "上传请求（前 15）：",
        ...uploads.slice(0, 15).map((r) => `  ${r.ip} ${r.method} ${(r.url || "").slice(0, 90)} → ${r.status} ${r.size ? fmtSize(r.size) : ""}`),
        "",
        "疑似 webshell（同 IP 反复访问同一脚本）：",
        ...repeat.slice(0, 10).map((e) => `  ${e.ip.padEnd(16)} ${e.url.slice(0, 60).padEnd(60)} ${e.n} 次（POST ${e.posts}）最大响应 ${fmtSize(e.size)}`),
        "",
        `长参数 / 大响应（外传与注入载荷常见，前 12）：`,
        ...exfil.slice(0, 12).map((r) => `  ${r.ip} ${r.method} ${(r.url || "").slice(0, 100)} → ${r.status} ${fmtSize(r.size || 0)}`),
        "",
        "判读：",
        "  · 「上传 200 → 随后同 IP 访问该文件名」几乎必是 webshell 落地。",
        "  · GET 参数超长且内容像 base64/hex = 数据外传（DNS/HTTP 隧道）。",
        "  · 响应固定上千字节且请求路径固定 = 命令回显通道。",
      ].join("\n"),
    };
  },
});

/* ================= 7. JSON 日志聚合 ================= */
register({
  id: "log-json",
  cat: "log",
  name: "JSON 日志字段聚合",
  desc: "对 JSON lines（ELK/Loki/自研）自动发现字段并聚合：枚举型给分布，数值型给 min/max/avg，字符串型给 Top 值。",
  tags: ["forensic"],
  kind: "file",
  params: [{ key: "top", label: "每字段 Top 值", type: "number", default: 5 }],
  runFile: async (bytes, p) => {
    const text = bytesStr(bytes);
    const objs = [];
    for (const line of text.split(/\r?\n/)) {
      const s = line.trim();
      if (!s.startsWith("{")) continue;
      try { objs.push(JSON.parse(s)); } catch { /* 跳过坏行 */ }
    }
    if (!objs.length) return { text: "没有 JSON 行（每行一个完整对象）。若是缩进的多行 JSON，先用「JSON 工具」压平。" };
    const top = Number(p.top) || 5;
    const fields = new Map();
    for (const o of objs) {
      for (const [k, v] of Object.entries(o)) {
        if (v !== null && typeof v === "object") continue;
        if (!fields.has(k)) fields.set(k, []);
        fields.get(k).push(v);
      }
    }
    const lines = [];
    for (const [k, vals] of [...fields.entries()].sort((a, b) => b[1].length - a[1].length)) {
      const nums = vals.filter((v) => typeof v === "number");
      if (nums.length === vals.length && vals.length) {
        const min = Math.min(...nums), max = Math.max(...nums);
        const avg = nums.reduce((a, b) => a + b, 0) / nums.length;
        lines.push(`  ${k.padEnd(22)} 数值  n=${vals.length}  min=${min}  max=${max}  avg=${avg.toFixed(2)}`);
        continue;
      }
      const m = new Map();
      for (const v of vals) { const s = String(v); m.set(s, (m.get(s) || 0) + 1); }
      const uniq = m.size;
      const topv = [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, top);
      lines.push(`  ${k.padEnd(22)} 枚举  n=${vals.length}  唯一=${uniq}  ${uniq <= 12 ? "（低基数）" : ""}`);
      for (const [v, c] of topv) lines.push(`      ${String(c).padStart(6)}  ${v.slice(0, 80)}`);
    }
    return {
      text: [
        `JSON 对象 ${objs.length} 个　字段 ${fields.size} 个`,
        "",
        ...lines,
        "",
        "判读：低基数枚举字段（level/status）看分布是否异常；高基数（ip/user/path）看 Top 是否集中在单一来源。",
      ].join("\n"),
    };
  },
});
