#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Start.py — 本地静态服务器（给杂货铺 · EBMisc 用）

为什么需要它：
  · .wasm 必须以 application/wasm 下发，浏览器才会流式编译（steghide / zxing 扫码）；
  · ES module + Web Worker 在 file:// 下会被同源策略拦住；
  · 部分能力（SharedArrayBuffer）需要 COOP/COEP 响应头。

用法：
  py Start.py            # 默认 8180
  py Start.py 9000       # 指定端口
会自动用系统默认浏览器打开控制台。
"""
import base64
import glob
import http.server
import functools
import json
import os
import platform
import queue
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import webbrowser

ROOT = os.path.dirname(os.path.abspath(__file__))

# ---------------- 本机环境探测（供顶栏「环境」面板使用） ----------------
# 只读、只在本机命令行内取值，结果不外发。唯一的写盘是 tools.conf.json：
# 用户在面板里「连接」某个工具时，把它的可执行文件路径记下来，下次启动直接复用。
_ENV_CACHE = {"t": 0.0, "data": None}
_ENV_TTL = 30.0
CONF_PATH = os.path.join(ROOT, "tools.conf.json")
# 外观偏好（界面风格 / 昼夜 / 主题配色 / 动效）：落盘到 ui.conf.json，换浏览器或换端口也能恢复
PREFS_PATH = os.path.join(ROOT, "ui.conf.json")
PREF_STYLES = ("ir", "soc", "kali", "analyst")
PREF_THEMES = ("system", "light", "dark")
MAX_UPLOAD = 96 * 1024 * 1024      # 单个压缩包上传上限
MAX_OUT_EACH = 12 * 1024 * 1024     # 单条目回传上限
MAX_OUT_TOTAL = 48 * 1024 * 1024    # 全部条目回传上限
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

TOOL_LABELS = {"python": "Python", "node": "Node.js", "sevenzip": "7-Zip", "ffmpeg": "FFmpeg"}
TOOL_BINS = {
    "sevenzip": ["7z.exe", "7za.exe", "7zr.exe", "7z"],
    "node": ["node.exe", "node"],
    "ffmpeg": ["ffmpeg.exe", "ffmpeg"],
}
TOOL_DIRS = {
    "sevenzip": [
        r"C:\Program Files\7-Zip",
        r"C:\Program Files (x86)\7-Zip",
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "7-Zip"),
        os.path.join(os.environ.get("ProgramFiles", ""), "7-Zip"),
        os.path.join(ROOT, "tools"),
        os.path.join(ROOT, "tools", "7zip"),
    ],
    "ffmpeg": [os.path.join(ROOT, "tools"), os.path.join(ROOT, "tools", "ffmpeg")],
    "node": [r"C:\Program Files\nodejs", os.path.join(ROOT, "tools", "node")],
}


def _load_conf():
    try:
        with open(CONF_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_conf(conf):
    tmp = CONF_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(conf, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONF_PATH)


def _sanitize_prefs(raw):
    out = {}
    if not isinstance(raw, dict):
        return out
    if raw.get("style") in PREF_STYLES:
        out["style"] = raw["style"]
    if raw.get("theme") in PREF_THEMES:
        out["theme"] = raw["theme"]
    if isinstance(raw.get("accent"), str):
        a = raw["accent"].strip().lower()
        if a == "":
            out["accent"] = ""
        elif re.match(r"^#[0-9a-f]{6}$", a):
            out["accent"] = a
    if raw.get("motion") in ("0", "1", True, False):
        out["motion"] = "1" if raw.get("motion") in ("1", True) else "0"
    return out


def _load_prefs():
    try:
        with open(PREFS_PATH, "r", encoding="utf-8") as f:
            return _sanitize_prefs(json.load(f))
    except Exception:
        return {}


def _save_prefs(prefs):
    tmp = PREFS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(prefs, f, ensure_ascii=False, indent=2)
    os.replace(tmp, PREFS_PATH)


def _load_prefs_saved_at():
    try:
        with open(PREFS_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("savedAt", "") if isinstance(data, dict) and isinstance(data.get("savedAt"), str) else ""
    except Exception:
        return ""


def _prefs_payload(**extra):
    payload = {"ok": True, "runtime": "python", "file": "ui.conf.json", "prefs": _load_prefs()}
    payload.update(extra)
    if not payload.get("savedAt"):
        at = _load_prefs_saved_at()
        if at:
            payload["savedAt"] = at
    return payload


def _run(cmd, timeout=4.0):
    """执行命令，返回 (rc, 合并输出)。缺失 / 超时 / 异常返回 (None, "")。"""
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
        out = (r.stdout or b"").decode("utf-8", "replace") + (r.stderr or b"").decode("utf-8", "replace")
        return r.returncode, out
    except Exception:
        return None, ""


def _resolve_exe(name, raw):
    """把用户给的路径（文件 / 目录 / 带引号）解析成可执行文件路径，失败返回 ""。"""
    p = str(raw or "").strip().strip('"').strip("'")
    if not p:
        return ""
    p = os.path.expandvars(os.path.expanduser(p))
    if os.path.isdir(p):
        for b in TOOL_BINS.get(name, []):
            c = os.path.join(p, b)
            if os.path.isfile(c):
                return os.path.normpath(c)
        for b in TOOL_BINS.get(name, []):
            hits = sorted(glob.glob(os.path.join(p, "*", b)))
            if hits:
                return os.path.normpath(hits[0])
        return ""
    return os.path.normpath(p) if os.path.isfile(p) else ""


def _probe_version(name, exe):
    """跑一次该工具取版本号；不能跑或版本取不到返回 ""。"""
    if name == "sevenzip":
        _, txt = _run([exe, "i", "-sccUTF-8"], 5)
        m = re.search(r"7-Zip\s+([0-9.]+(?:\s*\([^)]+\))?)", txt)
        if m:
            return "7-Zip " + m.group(1).strip()
        _, txt = _run([exe], 3)   # 极老版本没有 i 子命令时靠横幅
        m = re.search(r"7-Zip\s+([0-9.]+(?:\s*\([^)]+\))?)", txt)
        return ("7-Zip " + m.group(1).strip()) if m else ""
    if name == "node":
        _, txt = _run([exe, "--version"], 3)
        first = (txt.strip().splitlines() or [""])[0].strip()
        return first if re.match(r"^v\d", first) else ""
    if name == "ffmpeg":
        _, txt = _run([exe, "-version"], 3)
        m = re.search(r"ffmpeg version (\S+)", txt)
        return m.group(1) if m else ""
    return ""


def _is_bundled(path):
    """判断可执行文件是否随包分发（位于本目录 tools/ 下），供前端标注「内置」。"""
    try:
        root = os.path.realpath(ROOT)
        real = os.path.realpath(path)
        return os.path.commonpath([root, real]) == root and os.sep + "tools" + os.sep in real + os.sep
    except Exception:
        return False


def detect_tool(name):
    """按 配置 → 环境变量 → PATH → 常见安装目录 的顺序找一个工具。"""
    if name == "python":
        return {"key": name, "label": "Python", "ok": True, "version": platform.python_version(),
                "path": sys.executable, "source": "runtime",
                "bundled": _is_bundled(sys.executable), "connectable": False}
    out = {"key": name, "label": TOOL_LABELS.get(name, name), "ok": False, "version": "",
           "path": "", "source": "", "connectable": True}
    cands = []
    saved = _load_conf().get(name)
    if saved:
        cands.append((saved, "config"))
    for var in (name.upper() + "_PATH", name.upper() + "_HOME", "SEVENZIP_HOME" if name == "sevenzip" else ""):
        if var and os.environ.get(var):
            cands.append((os.environ[var], "env"))
    for b in TOOL_BINS.get(name, []):
        w = shutil.which(b)
        if w:
            cands.append((w, "PATH"))
    for d in TOOL_DIRS.get(name, []):
        if d:
            cands.append((d, "auto"))
    for raw, source in cands:
        exe = _resolve_exe(name, raw)
        if not exe:
            continue
        ver = _probe_version(name, exe)
        if ver:
            return {"key": name, "label": TOOL_LABELS.get(name, name), "ok": True,
                    "version": ver, "path": exe, "source": source,
                    "bundled": _is_bundled(exe), "connectable": True}
    return out


def env_payload(force=False):
    now = time.time()
    if not force and _ENV_CACHE["data"] and now - _ENV_CACHE["t"] < _ENV_TTL:
        return _ENV_CACHE["data"]
    tools = {k: detect_tool(k) for k in TOOL_LABELS}
    missing = [v["label"] for v in tools.values() if not v["ok"] and v["key"] != "python"]
    data = {
        "app": "EBMisc",
        "author": "圆肖",
        "platform": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "hostname": platform.node(),
        "arch": platform.architecture()[0],
        "python": platform.python_version(),
        "tools": tools,
        "confPath": CONF_PATH,
        "note": "" if not missing else "未检测到：" + "、".join(missing) + "。点对应行的「连接」指定可执行文件路径即可启用。",
    }
    _ENV_CACHE.update(t=now, data=data)
    return data


# ---------------- 本地工具检查（data/localtools.json：用途 / 快捷说明 / 核心 op 映射） ----------------
LOCAL_TOOLS_PATH = os.path.join(ROOT, "data", "localtools.json")
_LOCAL_TOOLS_CACHE = {"t": 0.0, "data": None}


def _load_local_catalog():
    now = time.time()
    if _LOCAL_TOOLS_CACHE["data"] is not None and now - _LOCAL_TOOLS_CACHE["t"] < 300:
        return _LOCAL_TOOLS_CACHE["data"]
    try:
        with open(LOCAL_TOOLS_PATH, "r", encoding="utf-8") as f:
            cat = json.load(f)
    except Exception:
        cat = {}
    if not isinstance(cat, dict) or not isinstance(cat.get("tools"), list):
        cat = {"toolRoot": "", "tools": []}
    _LOCAL_TOOLS_CACHE.update(t=now, data=cat)
    return cat


def _expand_local_path(raw, cat):
    """展开 %ProgramFiles% / %APP% / %MISC_ROOT% 等变量；有未解析变量返回空串。"""
    s = str(raw or "").strip().strip('"').strip("'")
    if not s:
        return ""
    s = re.sub(r"%APP%", lambda _m: ROOT, s, flags=re.I)
    s = re.sub(r"%MISC_ROOT%", lambda _m: str(cat.get("toolRoot") or ""), s, flags=re.I)
    s = os.path.expandvars(s)
    if re.search(r"%[^%]+%", s):
        return ""
    return s


def _locate_local_tool(t, cat, conf):
    """顺序：手动连接 → 随包内置 → 工具目录(portable) → 安装位置 → PATH。只读检查文件存在。"""
    cands = []
    local = conf.get("localtools") if isinstance(conf.get("localtools"), dict) else {}
    saved = local.get(t.get("id"))
    if saved:
        cands.append((_expand_local_path(saved, cat), "手动连接"))
    for rel in t.get("bundled") or []:
        cands.append((os.path.join(ROOT, *str(rel).split("/")), "随包内置"))
    root = str(cat.get("toolRoot") or "")
    if root:
        for rel in t.get("portable") or []:
            cands.append((os.path.join(root, *str(rel).split("/")), "工具目录"))
    for raw in t.get("paths") or []:
        cands.append((_expand_local_path(raw, cat), "安装位置"))
    for b in t.get("bins") or []:
        try:
            w = shutil.which(str(b))
        except Exception:
            w = ""
        if w:
            cands.append((w, "PATH"))
    for p, src in cands:
        if p and os.path.isfile(p):
            return {"ok": True, "path": os.path.normpath(p), "source": src}
    return {"ok": False, "path": "", "source": ""}


def local_tools_payload():
    cat = _load_local_catalog()
    conf = _load_conf()
    tools = []
    for t in cat.get("tools", []):
        r = _locate_local_tool(t, cat, conf)
        tools.append({"id": t.get("id", ""), "name": t.get("name", ""), "ok": r["ok"],
                      "path": r["path"], "source": r["source"]})
    return {"ok": True, "backend": "python", "platform": platform.system(),
            "toolRoot": cat.get("toolRoot") or "",
            "total": len(tools), "connected": sum(1 for x in tools if x["ok"]), "tools": tools}


def _parse_slt(txt):
    """解析 7z l -slt 的键值块（---------- 之后才是条目）。"""
    entries, cur, started = [], {}, False
    for line in (txt or "").splitlines():
        line = line.rstrip("\r")
        if line.startswith("----------"):
            started = True
            continue
        if not line.strip():
            if started and cur.get("Path"):
                entries.append(cur)
            cur = {}
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            cur[k.strip()] = v.strip()
    if started and cur.get("Path"):
        entries.append(cur)
    out = []
    for e in entries:
        path = (e.get("Path") or "").replace("\\", "/")
        is_dir = (e.get("Attributes") or "").startswith("D") or (e.get("Folder") == "+")
        out.append({
            "path": path,
            "dir": is_dir,
            "size": int(e.get("Size") or 0) if str(e.get("Size") or "").isdigit() else 0,
            "packed": int(e.get("Packed Size") or 0) if str(e.get("Packed Size") or "").isdigit() else 0,
            "crc": e.get("CRC") or "",
            "method": e.get("Method") or "",
            "encrypted": (e.get("Encrypted") or "").strip() == "+",
            "mtime": e.get("Modified") or "",
        })
    return out


def _text_preview(data, limit=1600):
    """把字节尽量读成文本预览，返回 (文本, 是否像文本)。"""
    if not data:
        return "", False
    sample = data[:limit]
    txt = sample.decode("utf-8", "replace")
    printable = sum(1 for c in txt if c.isprintable() or c in "\r\n\t")
    ratio = printable / max(1, len(txt))
    if ratio < 0.85:
        return "", False
    return txt, True


# ---------------- MCP 客户端（AI 设置 → MCP：Streamable HTTP / stdio） ----------------
# 只在本机回环服务里执行，供 /api/mcp/tools（列出工具）与 /api/mcp/call（调用工具）使用。
MCP_PROTOCOL = "2025-03-26"
MCP_TIMEOUT = 30
MCP_CALL_TIMEOUT = 60


def _mcp_norm_server(raw):
    if not isinstance(raw, dict):
        raise ValueError("缺少 MCP 服务器配置")
    transport = "stdio" if raw.get("transport") == "stdio" else "http"

    def clean_map(h):
        out = {}
        if isinstance(h, dict):
            for k, v in h.items():
                if str(k).strip():
                    out[str(k).strip()] = "" if v is None else str(v)
        return out

    if transport == "http":
        url = str(raw.get("url") or "").strip()
        if not re.match(r"^https?://", url, re.I):
            raise ValueError("MCP 地址需要以 http:// 或 https:// 开头")
        return {"transport": transport, "url": url, "headers": clean_map(raw.get("headers"))}
    command = str(raw.get("command") or "").strip()
    if not command:
        raise ValueError("stdio 传输需要填写启动命令（如 npx / python）")
    args = [str(x) for x in raw.get("args")] if isinstance(raw.get("args"), list) else []
    return {"transport": transport, "command": command, "args": args, "env": clean_map(raw.get("env"))}


def _mcp_parse_response(text, content_type, expect_id):
    raw = (text or "").strip()
    if not raw:
        return None
    if "text/event-stream" in (content_type or "") or re.match(r"^(data|event|id):", raw):
        fallback = None
        for block in re.split(r"\r?\n\r?\n", raw):
            lines = [l[5:].strip() for l in block.splitlines() if l.startswith("data:")]
            if not lines:
                continue
            try:
                msg = json.loads("\n".join(lines))
            except Exception:
                continue
            if isinstance(msg, dict) and ("result" in msg or "error" in msg):
                if expect_id is None or msg.get("id") == expect_id:
                    return msg
                if fallback is None:
                    fallback = msg
        return fallback
    try:
        return json.loads(raw)
    except Exception:
        raise RuntimeError("MCP 返回的不是合法 JSON：" + raw[:160])


def _mcp_http_session(srv, fn):
    sid = [""]

    def post(payload, timeout=MCP_TIMEOUT, optional=False):
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "User-Agent": "EBMisc-MCP/1.0",
        }
        headers.update(srv.get("headers") or {})
        if sid[0]:
            headers["Mcp-Session-Id"] = sid[0]
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(srv["url"], data=data, headers=headers, method="POST")
        try:
            resp = urllib.request.urlopen(req, timeout=timeout)
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read().decode("utf-8", "replace")
            except Exception:
                pass
            if optional:
                return None
            raise RuntimeError("MCP 服务返回 HTTP %s%s" % (e.code, ("：" + body[:200]) if body else ""))
        except Exception as e:
            raise RuntimeError("无法连接 MCP 服务：%s" % e)
        new_sid = resp.headers.get("Mcp-Session-Id") or ""
        if new_sid:
            sid[0] = new_sid
        ctype = resp.headers.get("Content-Type") or ""
        try:
            text = resp.read().decode("utf-8", "replace")
        finally:
            try:
                resp.close()
            except Exception:
                pass
        msg = _mcp_parse_response(text, ctype, payload.get("id"))
        if payload.get("id") is not None and msg is None and not optional:
            raise RuntimeError("MCP 服务没有返回对应响应")
        return msg

    init = post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": MCP_PROTOCOL, "capabilities": {},
                            "clientInfo": {"name": "EBMisc-MCP", "version": "1.0.0"}}})
    if isinstance(init, dict) and init.get("error"):
        err = init["error"]
        raise RuntimeError("MCP 初始化失败：%s" % (err.get("message") if isinstance(err, dict) else err))
    try:
        post({"jsonrpc": "2.0", "method": "notifications/initialized"}, optional=True)
    except Exception:
        pass
    state = {"id": 1}

    def rpc(method, params=None, timeout=MCP_TIMEOUT):
        state["id"] += 1
        mid = state["id"]
        msg = post({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}}, timeout)
        if not isinstance(msg, dict):
            raise RuntimeError("MCP 服务没有返回响应")
        if msg.get("error"):
            err = msg["error"]
            raise RuntimeError(err.get("message") if isinstance(err, dict) else str(err))
        return msg.get("result")

    return fn(rpc, (init or {}).get("result") if isinstance(init, dict) else None)


def _mcp_stdio_session(srv, fn):
    cmd = [srv["command"]] + list(srv.get("args") or [])
    env = os.environ.copy()
    env.update({str(k): str(v) for k, v in (srv.get("env") or {}).items()})
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=env, creationflags=CREATE_NO_WINDOW)
    except Exception as e:
        raise RuntimeError("无法启动 MCP 进程：%s（%s）" % (e, srv["command"]))
    inbox = queue.Queue()
    state = {"err": ""}

    def reader():
        try:
            while True:
                line = p.stdout.readline()
                if not line:
                    break
                try:
                    msg = json.loads(line.decode("utf-8", "replace"))
                except Exception:
                    continue
                if isinstance(msg, dict):
                    inbox.put(msg)
        except Exception:
            pass
        finally:
            inbox.put(None)

    def err_reader():
        try:
            while True:
                chunk = p.stderr.readline()
                if not chunk:
                    break
                state["err"] = (state["err"] + chunk.decode("utf-8", "replace"))[-1200:]
        except Exception:
            pass

    threading.Thread(target=reader, daemon=True).start()
    threading.Thread(target=err_reader, daemon=True).start()

    def send(obj):
        try:
            p.stdin.write((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
            p.stdin.flush()
        except Exception:
            raise RuntimeError("MCP 进程已退出，无法写入请求%s" % (("：" + state["err"][-240:]) if state["err"] else ""))

    state["id"] = 1

    def rpc(method, params=None, timeout=MCP_TIMEOUT):
        state["id"] += 1
        mid = state["id"]
        send({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}})
        deadline = time.time() + timeout
        while True:
            left = deadline - time.time()
            if left <= 0:
                raise RuntimeError("MCP 进程响应超时（>%ds）%s" % (
                    int(timeout), ("：" + state["err"][-240:]) if state["err"] else ""))
            try:
                msg = inbox.get(timeout=left)
            except queue.Empty:
                continue
            if msg is None:
                try:
                    p.wait(timeout=1)
                except Exception:
                    pass
                raise RuntimeError("MCP 进程已退出%s%s" % (
                    ("（code %s）" % p.returncode) if p.returncode is not None else "",
                    ("：" + state["err"][-300:]) if state["err"] else ""))
            if msg.get("id") == mid and ("result" in msg or "error" in msg):
                if msg.get("error"):
                    err = msg["error"]
                    raise RuntimeError(err.get("message") if isinstance(err, dict) else str(err))
                return msg.get("result")

    def kill():
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True,
                               creationflags=CREATE_NO_WINDOW)
            else:
                p.kill()
        except Exception:
            pass
        try:
            p.stdin.close()
        except Exception:
            pass

    try:
        init = rpc("initialize", {"protocolVersion": MCP_PROTOCOL, "capabilities": {},
                                  "clientInfo": {"name": "EBMisc-MCP", "version": "1.0.0"}}, 20)
        try:
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        except Exception:
            pass
        return fn(rpc, init)
    finally:
        kill()


def _mcp_run(raw, fn):
    srv = _mcp_norm_server(raw)
    if srv["transport"] == "stdio":
        return _mcp_stdio_session(srv, fn)
    return _mcp_http_session(srv, fn)


def _mcp_collect_tools(rpc, init):
    tools, cursor = [], ""
    for _ in range(10):
        res = rpc("tools/list", {"cursor": cursor} if cursor else {})
        res = res if isinstance(res, dict) else {}
        for t in res.get("tools") or []:
            if not isinstance(t, dict):
                continue
            name = str(t.get("name") or "")
            if not name:
                continue
            schema = t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else None
            tools.append({"name": name, "description": str(t.get("description") or "")[:800],
                          "inputSchema": schema})
        cursor = str(res.get("nextCursor") or "")
        if not cursor:
            break
    info = init if isinstance(init, dict) else {}
    return {"tools": tools, "serverInfo": info.get("serverInfo") or {},
            "protocolVersion": str(info.get("protocolVersion") or "")}


class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".js": "text/javascript; charset=utf-8",
        ".mjs": "text/javascript; charset=utf-8",
        ".wasm": "application/wasm",
        ".json": "application/json; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".svg": "image/svg+xml",
        ".webp": "image/webp",
        ".map": "application/json",
    }

    def end_headers(self):
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
        self.send_header("Cross-Origin-Resource-Policy", "cross-origin")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def _json(self, payload, status=200):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/api/health":
            return self._json({"ok": True, "app": "EBMisc", "author": "圆肖", "port": self.server.server_address[1]})
        if path == "/api/env":
            return self._json(env_payload(force="force=1" in query))
        if path == "/api/localtools":
            return self._json(local_tools_payload())
        if path == "/api/prefs":
            return self._json(_prefs_payload())
        return super().do_GET()

    # ---------- 写接口：只监听 127.0.0.1，仅做本机工具连接与本地解包 ----------
    def do_POST(self):
        path = self.path.split("?")[0]
        if not path.startswith("/api/"):
            return self.send_error(404)
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > MAX_UPLOAD:
            return self._json({"ok": False, "error": "文件过大（上限 %d MB）" % (MAX_UPLOAD // 1048576)}, 413)
        body = self.rfile.read(length) if length > 0 else b""
        if path == "/api/ai/chat":
            return self._api_ai_chat(body)
        if path == "/api/mcp/tools":
            return self._api_mcp_tools(body)
        if path == "/api/mcp/call":
            return self._api_mcp_call(body)
        if path == "/api/prefs":
            return self._api_prefs_set(body)
        if path == "/api/tools/set":
            return self._api_tool_set(body)
        if path == "/api/tools/reset":
            return self._api_tool_reset(body)
        if path == "/api/tools/detect":
            return self._api_tool_detect(body)
        if path == "/api/localtools/set":
            return self._api_local_tool_set(body)
        if path == "/api/localtools/reset":
            return self._api_local_tool_reset(body)
        if path == "/api/7z/extract":
            return self._api_7z_extract(body)
        return self._json({"ok": False, "error": "未知接口：" + path}, 404)

    def _body_json(self, body):
        try:
            data = json.loads(body.decode("utf-8") or "{}")
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _api_local_tool_set(self, body):
        """手动连接一个本地工具：校验路径存在（可给目录，自动找 bins），写入 tools.conf.json。"""
        data = self._body_json(body)
        cat = _load_local_catalog()
        tid = str(data.get("id") or "")
        tool = next((t for t in cat.get("tools", []) if t.get("id") == tid), None)
        if not tool:
            return self._json({"ok": False, "error": "不在本地工具目录中：" + tid}, 400)
        p = _expand_local_path(data.get("path"), cat)
        if not p:
            return self._json({"ok": False, "error": "路径为空或包含未解析的环境变量"}, 400)
        if not os.path.exists(p):
            return self._json({"ok": False, "error": "路径不存在：" + p}, 400)
        if os.path.isdir(p):
            bins = [b for b in (tool.get("bins") or []) if b]
            found = ""
            for b in bins:
                c = os.path.join(p, b)
                if os.path.isfile(c):
                    found = c
                    break
            if not found:
                try:
                    for sub in sorted(os.listdir(p)):
                        sp = os.path.join(p, sub)
                        if not os.path.isdir(sp):
                            continue
                        for b in bins:
                            c = os.path.join(sp, b)
                            if os.path.isfile(c):
                                found = c
                                break
                        if found:
                            break
                except Exception:
                    pass
            if not found:
                return self._json({"ok": False, "error": "该目录下没找到 %s 的可执行文件（%s）" %
                                   (tool.get("name"), " / ".join(bins) or "未配置")}, 400)
            p = found
        elif not os.path.isfile(p):
            return self._json({"ok": False, "error": "路径不是文件：" + p}, 400)
        conf = _load_conf()
        local = conf.get("localtools") if isinstance(conf.get("localtools"), dict) else {}
        local[tid] = os.path.normpath(p)
        conf["localtools"] = local
        try:
            _save_conf(conf)
        except Exception as e:
            return self._json({"ok": False, "error": "写入 tools.conf.json 失败：%s" % e}, 500)
        out = local_tools_payload()
        out["saved"] = os.path.normpath(p)
        _ENV_CACHE.update(t=0.0, data=None)
        return self._json(out)

    def _api_local_tool_reset(self, body):
        data = self._body_json(body)
        tid = str(data.get("id") or "")
        conf = _load_conf()
        local = conf.get("localtools") if isinstance(conf.get("localtools"), dict) else {}
        if tid in local:
            local.pop(tid, None)
            conf["localtools"] = local
            try:
                _save_conf(conf)
            except Exception:
                pass
        return self._json(local_tools_payload())

    def _api_mcp_tools(self, body):
        """连接 MCP 服务器并列出可用工具（http / stdio 均可）。"""
        data = self._body_json(body)
        try:
            out = _mcp_run(data.get("server"), _mcp_collect_tools)
            payload = {"ok": True}
            payload.update(out)
            return self._json(payload)
        except Exception as e:
            return self._json({"ok": False, "error": str(e)})

    def _api_mcp_call(self, body):
        """调用 MCP 服务器上的一个工具，返回 CallToolResult。"""
        data = self._body_json(body)
        name = str(data.get("name") or "").strip()
        if not name:
            return self._json({"ok": False, "error": "缺少 MCP 工具名 name"}, 400)
        args = data.get("args") if isinstance(data.get("args"), dict) else {}
        try:
            result = _mcp_run(data.get("server"),
                              lambda rpc, _init: rpc("tools/call", {"name": name, "arguments": args},
                                                     MCP_CALL_TIMEOUT))
            return self._json({"ok": True, "result": result})
        except Exception as e:
            return self._json({"ok": False, "error": str(e)})

    def _api_ai_chat(self, body):
        """AI 解题助手的模型转发：{baseUrl, apiKey, payload} → OpenAI 兼容接口，按块流式回传。"""
        try:
            data = json.loads(body.decode("utf-8") or "{}")
        except Exception:
            return self._json({"ok": False, "error": "请求体不是合法 JSON"}, 400)
        base_url = str(data.get("baseUrl") or "").strip()
        api_key = str(data.get("apiKey") or "").strip()
        payload = data.get("payload")
        if not isinstance(payload, dict) or not isinstance(payload.get("messages"), list):
            return self._json({"ok": False, "error": "缺少 messages"}, 400)
        if not re.match(r"^https?://", base_url, re.I):
            return self._json({"ok": False, "error": "接口地址只支持 http/https"}, 400)
        headers = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream" if payload.get("stream") else "application/json",
            "Accept-Encoding": "identity",
            "User-Agent": "EBMisc-AI-Proxy/1.0",
        }
        if api_key:
            headers["Authorization"] = "Bearer " + api_key
        req = urllib.request.Request(
            base_url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers=headers, method="POST")
        try:
            resp = urllib.request.urlopen(req, timeout=300)
        except urllib.error.HTTPError as e:
            err_body = b""
            try:
                err_body = e.read()
            except Exception:
                pass
            self.send_response(e.code)
            self.send_header("Content-Type", e.headers.get("Content-Type") or "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(err_body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(err_body)
            except Exception:
                pass
            return
        except Exception as e:
            return self._json({"ok": False, "error": "转发到模型接口失败：%s" % e}, 502)
        try:
            self.send_response(getattr(resp, "status", 200))
            self.send_header("Content-Type", resp.headers.get("Content-Type") or "application/json; charset=utf-8")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("X-Eb-Ai-Proxy", "python")
            self.send_header("Connection", "close")
            self.end_headers()
            while True:
                chunk = resp.read(1024)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        except Exception as e:
            print("[ai-proxy] 流式转发中断：%s" % e)
        finally:
            try:
                resp.close()
            except Exception:
                pass

    def _api_prefs_set(self, body):
        """保存外观偏好（style / theme / accent / motion）到 ui.conf.json，返回合并后的完整偏好。"""
        data = self._body_json(body)
        src = data.get("prefs") if isinstance(data.get("prefs"), dict) else data
        incoming = _sanitize_prefs(src)
        if not incoming:
            return self._json({"ok": False, "error": "没有可保存的外观字段（style / theme / accent / motion）"}, 400)
        merged = _load_prefs()
        merged.update(incoming)
        merged["savedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            _save_prefs(merged)
        except Exception as e:
            return self._json({"ok": False, "error": "写入 ui.conf.json 失败（请检查目录写权限）：%s" % e}, 500)
        return self._json(_prefs_payload(savedAt=merged["savedAt"]))

    def _api_tool_set(self, body):
        data = self._body_json(body)
        name = str(data.get("name") or "")
        if name not in TOOL_BINS:
            return self._json({"ok": False, "error": "不支持连接该工具：" + name})
        exe = _resolve_exe(name, data.get("path"))
        if not exe:
            return self._json({"ok": False, "error": "路径里找不到可执行文件（目录下需有 %s）"
                              % " / ".join(TOOL_BINS[name])})
        ver = _probe_version(name, exe)
        if not ver:
            return self._json({"ok": False, "error": "文件存在但调不起来（不是 %s 的可执行文件，或缺少依赖 DLL）"
                              % TOOL_LABELS.get(name, name), "path": exe})
        conf = _load_conf()
        conf[name] = exe
        _save_conf(conf)
        _ENV_CACHE.update(t=0.0, data=None)
        return self._json({"ok": True, "name": name, "label": TOOL_LABELS.get(name, name),
                           "version": ver, "path": exe, "env": env_payload(True)})

    def _api_tool_reset(self, body):
        data = self._body_json(body)
        name = str(data.get("name") or "")
        conf = _load_conf()
        if name in conf:
            conf.pop(name, None)
            _save_conf(conf)
            _ENV_CACHE.update(t=0.0, data=None)
        return self._json({"ok": True, "env": env_payload(True)})

    def _api_tool_detect(self, body):
        data = self._body_json(body)
        name = str(data.get("name") or "")
        if name not in TOOL_BINS:
            return self._json({"ok": False, "error": "不支持该工具：" + name})
        # 顺序：已保存路径 → 环境变量 → PATH → 常见安装目录（已保存的可用就直接返回）
        found = detect_tool(name)
        if found["ok"]:
            conf = _load_conf()
            if conf.get(name) != found["path"]:
                conf[name] = found["path"]
                _save_conf(conf)
            _ENV_CACHE.update(t=0.0, data=None)
            return self._json({"ok": True, "path": found["path"], "version": found["version"],
                               "source": found["source"], "env": env_payload(True)})
        _ENV_CACHE.update(t=0.0, data=None)
        return self._json({"ok": False, "error": "常见位置未找到 %s，请手动指定路径"
                           % TOOL_LABELS.get(name, name), "env": env_payload(True)})

    def _api_7z_extract(self, body):
        tool = detect_tool("sevenzip")
        if not tool["ok"]:
            return self._json({"ok": False, "needConnect": True,
                               "error": "尚未连接 7-Zip。请在「环境」面板的 7-Zip 行点「连接」指定 7z.exe。"}, 400)
        exe = tool["path"]
        raw_name = self.headers.get("X-File-Name") or ""
        try:
            name = base64.b64decode(raw_name).decode("utf-8") if raw_name else "upload.bin"
        except Exception:
            name = "upload.bin"
        name = os.path.basename(name.replace("\\", "/")) or "upload.bin"
        pw = ""
        raw_pw = self.headers.get("X-Archive-Pass") or ""
        if raw_pw:
            try:
                pw = base64.b64decode(raw_pw).decode("utf-8")
            except Exception:
                pw = ""
        if not body:
            return self._json({"ok": False, "error": "没有收到文件内容"}, 400)

        tmp = tempfile.mkdtemp(prefix="ebmisc7z-")
        try:
            src = os.path.join(tmp, name)
            with open(src, "wb") as f:
                f.write(body)
            outdir = os.path.join(tmp, "out")
            os.makedirs(outdir, exist_ok=True)
            pwarg = "-p" + pw

            rc_l, log_l = _run([exe, "l", "-slt", "-sccUTF-8", "-bd", pwarg, src], 25)
            entries = _parse_slt(log_l)
            rc_x, log_x = _run([exe, "x", "-y", "-bd", "-sccUTF-8", "-o" + outdir, pwarg, src], 120)

            logs = (log_l + "\n" + log_x).strip()
            wrong_pw = bool(re.search(r"(Wrong password|Can ?not open encrypted|encrypted archive|Data Error in encrypted)", logs, re.I))
            header_encrypted = bool(re.search(r"Can ?not open encrypted archive", logs, re.I))
            encrypted = header_encrypted or any(e["encrypted"] for e in entries)
            if rc_x not in (0, 1) or (rc_l not in (0, 1) and not entries):
                if wrong_pw:
                    err = ("口令不正确：包已加密（连文件名都加密了），请填对口令后重试" if header_encrypted
                           else "口令不正确：该包已加密，请填对口令后重试")
                else:
                    err = "7-Zip 无法解包：该文件可能不是压缩包、被截断，或使用了不支持的格式"
                return self._json({
                    "ok": False, "tool": tool["version"], "exe": exe, "error": err,
                    "encrypted": encrypted, "headerEncrypted": header_encrypted,
                    "entries": entries, "log": logs[-2600:],
                }, 200)

            files, total, truncated = [], 0, []
            for root, _dirs, names in os.walk(outdir):
                for fn in names:
                    full = os.path.join(root, fn)
                    rel = os.path.relpath(full, outdir).replace(os.sep, "/")
                    try:
                        size = os.path.getsize(full)
                    except OSError:
                        continue
                    item = {"path": rel, "size": size, "text": "", "base64": "", "truncated": False}
                    if size <= MAX_OUT_EACH and total + size <= MAX_OUT_TOTAL:
                        with open(full, "rb") as f:
                            data = f.read()
                        item["base64"] = base64.b64encode(data).decode("ascii")
                        txt, is_text = _text_preview(data)
                        item["text"] = txt if is_text else ""
                        total += size
                    else:
                        item["truncated"] = True
                        truncated.append(rel)
                    files.append(item)

            detail = "\n".join(log_x.splitlines()[-14:]) if log_x else ""
            return self._json({
                "ok": True, "tool": tool["version"], "exe": exe,
                "archive": name, "size": len(body),
                "encrypted": encrypted, "passwordUsed": bool(pw),
                "entries": entries, "files": files,
                "truncated": truncated, "rc": [rc_l, rc_x], "log": logs[-2600:], "tail": detail,
            })
        except Exception as exc:
            return self._json({"ok": False, "error": "服务端解包异常：%s" % exc}, 500)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def log_message(self, fmt, *args):
        # 静默，避免刷屏；出错时仍可见
        pass


def free_port(start=8180, tries=40):
    for p in range(start, start + tries):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", p)) != 0:
                return p
    return start


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else free_port(8180)
    os.chdir(ROOT)
    handler = functools.partial(Handler, directory=ROOT)
    class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True
        daemon_threads = True
        request_queue_size = 128

    with Server(("127.0.0.1", port), handler) as httpd:
        url = f"http://127.0.0.1:{port}/index.html"
        print("=" * 58)
        print("  杂货铺 · EBMisc   作者 圆肖")
        print(f"  目录  {ROOT}")
        print(f"  地址  {url}")
        print("  按 Ctrl+C 结束服务")
        print("=" * 58)
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n已停止。")
            httpd.shutdown()


if __name__ == "__main__":
    main()
