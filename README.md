# 杂货铺 · 通用杂项工具箱

> CTF Misc / 杂项题一站式本地工具箱：编解码、图片/音频/视频隐写、文件结构与取证、流量分析、序列化、口令与字典。
> **作者：圆肖** ｜ 纯前端 · 零外发 · 全部在本机浏览器内完成

操作台与整体设计参照同目录体系的《通用密码学工具箱》，但功能域完整替换为 Misc，并按 `D:\网络安全杂项学习\Misc` 的本地工具能力与 `WP` 目录中的杂项题解路径重新组织分类。

---

## 一、先跑起来

三种方式任选其一（**必须用 HTTP 打开，不能双击 index.html**，否则 ES module 与 WASM 会被浏览器拦截）：

| 方式 | 命令 | 说明 |
| --- | --- | --- |
| Windows 一键 | 双击 `Start-Windows.bat` | 优先用随包 `tools\python\python.exe`（**对方电脑不必装 Python / Node**），其次 `py` / `python`，最后 `node serve.mjs`；**全程不联网** |
| 随包便携 Python | `tools\python\python.exe Start.py` | 3.12.10 embeddable，默认 8180，端口占用自动顺延；解压即用 |
| 系统 Python | `python Start.py` | 与便携版等价；自动开浏览器 |
| Node | `node serve.mjs` | 零依赖内置静态服务（不是 `npx`）；浏览器内功能（含内置 7-Zip 引擎）不受影响，只是「本机工具探测」不可用 |

三个入口都只监听 `127.0.0.1`，不开放到局域网。

`Start.py` 已做三件关键事：`application/wasm` MIME（否则 steghide / zxing 无法实例化）、`COOP/COEP/CORP` 头（WASM 多线程）、多线程处理（避免并发模块请求被拒）。此外它还内置两个只读接口 `GET /api/health`、`GET /api/env`，供左侧图标轨底部「环境」面板读取本机 Python / Node / 7-Zip / FFmpeg 版本与平台信息（仅在 127.0.0.1 内应答，不联网、不写文件）。

独立页面「本地工具检查」（`#/localtools`，顶栏「工具索引」右侧入口）另用两组接口：`GET /api/localtools`（只读检查 `data/localtools.json` 列出的 16 款本机工具路径是否存在，不执行程序）、`POST /api/localtools/set | reset`（手动连接 / 重置，仅写 `tools.conf.json`）。`serve.mjs` 同样实现这三组接口，静态托管时面板降级为只读目录并提示启动本机服务。

外观偏好另有一组接口：`GET /api/prefs`（读取本机保存的界面风格 / 昼夜 / 主题配色 / 动效，顶层附带 `savedAt`）与 `POST /api/prefs`（保存，字段白名单校验后合并写入项目根目录 `ui.conf.json`，原子替换）。`serve.mjs` 与 `Start.py` 均已实现；每次打开工作台时先 `await` 读回保存值、恢复完成后页面才显示并首次渲染（启动期间 `is-preboot` 隐藏 body，最长等待 1.6 秒，失败退回 `localStorage`），换端口 / 换浏览器也能恢复同一套外观且首屏不闪默认模板；`ui.conf.json` 为本机配置，已加入 `.gitignore`。

AI 设置的 MCP 服务器另用两组接口：`POST /api/mcp/tools`（连接 MCP 服务器并列出可用工具）与 `POST /api/mcp/call`（调用指定工具并返回 CallToolResult）。`serve.mjs` 与 `Start.py` 均实现 MCP JSON-RPC 客户端（`initialize` → `notifications/initialized` → `tools/list` 分页 / `tools/call`），支持 Streamable HTTP（JSON 或 SSE 响应、`Mcp-Session-Id` 会话头）与 stdio（启动本机子进程，换行分隔 JSON-RPC，含超时与 Windows 进程树清理）；服务器配置由浏览器每次随请求带上，服务端不落盘。

### 完全离线可用

整套工具**没有任何外部依赖**：不引 CDN、不拉 Web 字体、不发任何出站请求。字体用系统字体栈，图标是内联 SVG。

需要运行时的部分也一并随包：

| 随包内容 | 位置 | 作用 |
| --- | --- | --- |
| 便携 Python 3.12.10 | `tools/python/`（约 22 MB） | 启动静态服务；对方电脑**不需要装 Python** |
| 7-Zip 命令行 | `tools/7zip/`（7z.exe + 7z.dll） | 超大包 / 需要落盘时的备用解包通道 |
| 7-Zip WASM 引擎 | `public/wasm/7z/`（7zz.wasm，1.65 MB） | 浏览器内直接解 RAR / 7z / 固实 / ZIP-AES / bz2 / xz / zstd |
| steghide / zxing | `public/wasm/` | 图片隐写与二维码 |

拷到一台**断网且什么都没装**的 Windows 机器上，解压压缩包、双击 `Start-Windows.bat` 即可完整运行——包括 RAR 与加密压缩包。

左侧图标轨底部「环境」面板新增**离线自检**一节，逐项 HEAD 探测本地关键资源（主程序 / 核心模块 / zxing / steghide），全部命中会显示「断网可完整运行」。

若用 `file://` 直接打开，页面会显示一张说明卡（普通内联脚本，不受 ES module 拦截影响），告诉你原因与正确启动方式，而不是停在空白页。

### 部署到 GitHub Pages（只读托管）

纯静态这一层可以直接托管，用于演示或分享，不需要任何服务器：

```
仓库 → Settings → Pages → Source: Deploy from a branch → Branch: main / (root) → Save
```

三个前提都已满足：`index.html` 在仓库根目录；样式与模块全部使用相对路径（`src/ui/app.css`、`src/main.js`）；WASM 通过 `new URL("public/wasm/…", document.baseURI)` 解析，因此在 `https://<用户名>.github.io/<仓库名>/` 这类子路径下同样命中，不会 404。

Pages 上会降级的能力（页面正常打开，仅对应行显示「未连接」）：

| 能力 | 原因 |
| --- | --- |
| 环境面板读取 Python / Node / 7-Zip 版本 | 依赖 `Start.py` 的 `/api/env`，Pages 只发静态文件 |
| 7-Zip 解包（`/api/7z/extract`） | 需要本机进程调用 `7z.exe` |
| 其余全部操作 | 均在浏览器内完成，与本地运行完全一致 |

若要把本机能力也提供出去，需另行托管一个 Python 后端，已超出静态托管范围。

---

## 二、设计要点

1. **注册表驱动 UI**：一个功能 = 一个 op 对象，UI 完全由数据生成，加功能不用碰界面代码。
2. **一键求解（solver 引擎 + 编码链）**：粘贴密文后先做结构嗅探，再分两路并进——① 古典密码无密钥求解（凯撒 / 仿射 / Atbash / ROT47 / 维吉尼亚 / Beaufort / Variant Beaufort / 栅栏 / 列转置 / 键盘位移 / 单表替换）；② 编码链递归展开（默认 3 层，可到 4 层）。外层是编码、内层是古典的套娃题会先自动脱壳再解内层，例如 `Base64 → 凯撒 位移 -5 → flag{...}` 一次到位。排序统一用语言模型，详见第五节。
3. **零外发**：没有任何网络请求，样本不出本机；WASM 也在本地 `public/wasm` 下。
4. **文件操作统一形态**：投放区 → 运行栏 → 单列输出（可导出文件、一键复制、结果可回填为输入）。
5. **每个文件类操作都带「下一步」提示**：例如 WAV 结构页直接给出 LSB / 频谱 / steghide 三条分支，避免在分类里乱翻。
6. **任何页面都能拖文件**：拖进去的瞬间就知道这是什么、内容是文本还是二进制、该进哪个操作。识别不看扩展名，按魔数 + 内容判定，详见「操作台怎么用」。
7. **分方向一键解题**：`#/onestep` 把「拿到文件不知道从哪下手」压缩成一次拖拽——按类型跳进对应方向并自动跑完整条链，结论在前、原始输出折叠在后。链内每一步复用已注册操作，不存在第二套实现。

---

## 三、功能总览（194 个操作 / 23 个功能分类 + 一键解题中枢 + AI 解题助手）

> 标 `*` 为需要投放文件的操作。**「脚本库 · Misc」** 页把桌面 `脚本\Misc` 目录里 39 个脚本做了完整索引：**39/39 项能力已全部内置成本工具的原生操作**（不需要 Python、第三方库或联网；单条脚本可对应多个内置操作，无需复制命令到本地运行）。

### 一键解题（分方向）

> 顶栏一级导航「一键解题」/ 左侧图标轨「解题」（`#/onestep`）。拖入文件 → 按魔数认类型 → 跳进对应方向 → **投放即自动跑完整条链**，输出「按可信度排序的结论 + 每步摘要 + 可展开的原始输出 + 导出的附件」。链内每一步都是复用已注册的单点操作，不另写实现。

| 入口 | 覆盖类型 | 链内容 |
| --- | --- | --- |
| 万能一键 `*` | 任意文件 | 认类型后自动选用下列某条链，等价于「拖进来就出结论」 |
| 图片一键 `*` | PNG / JPEG / BMP / WebP | PNG 块 → LSB 第 0 · 1 位 → 位平面 → 通道 R-G / R^G / G-B → 二维码 → steghide → 可打印串 → 尾部雕刻（11 步） |
| 压缩包一键 `*` | ZIP / RAR / 7z / gzip | 结构/伪加密 → **伪加密则先修（带 CRC 校验，修好的包直接接续后续步骤）** → 中央目录重建 → 条目解压 → **识别到真加密自动爆破（ZipCrypto：62 条字典 → 6 位数字 → 4 位数字；AES/RAR/7z：内置 7-Zip 34 条字典 → 0000-9999 掩码；命中即用明文接续后续步骤）** → **内建 7-Zip 清单** → **内建 7-Zip 解包（RAR/固实/AES 全格式，无需本机装工具）** → **嵌套递归解压 / 套娃逐层解压（clue 钥匙）/ 同质 txt 分析 / 批量二维码 / 图片时间戳** → 裸流解压 → 雕刻 → 字符串 |
| 流量一键 `*` | pcap / pcapng | 情报速览（网址/文件/工具/口令）→ 流量一把梭（已含情报速览）→ 主机画像 → 明文凭据 → 传输对象导出 → TLS 指纹 → DNS 隧道 → 扫描识别 → **流量自动找 flag** → USB HID → **仅当确认为 USB 抓包才跑鼠标轨迹** → WebShell 解密（条件） → 全流量关键字 |
| 日志一键 `*` | access / auth / JSON lines | 格式归一化 → 统计 → UA 指纹 → 上传落地外传 → 攻击链 → **取证溯源（嫌疑 IP / 时间线 / IOC）** → 认证爆破 → 时间桶 → 时间线 → JSON 聚合 |
| 音频一键 `*` | WAV / MP3 / FLAC | 结构 → LSB 第 0 · 1 位 → 摩斯提取 → 频谱图 → 字符串 |
| 动画一键 `*` | GIF / APNG | 结构速览 → 逐帧提取 → 帧差图 → APNG 帧 → 字符串 → 雕刻 |
| 文档一键 `*` | PDF / docx·xlsx·pptx / OLE | PDF 对象流 / Office 拆包 / OLE 串 → 字符串 → 雕刻 |
| 未知文件一键 `*` | 任意二进制 / .eml / 鼠标脚本 | 类型识别 → **.eml 钓鱼邮件研判 / 鼠标录制脚本点阵** → 区块熵 → 字符串 → PE / ELF 头（按类型）→ **zlib 偏移隐藏数据修复** → 雕刻 → hexview |
| 内存镜像一键 `*` | raw / LiME | 格式识别 → 关键字快筛 → 雕刻（>256 MB 自动跳过） |
| Windows 取证一键 `*` | evtx / lnk / reg | EVTX 快读 → 字符串（UTF-16 优先）→ 雕刻 |
| 文本一键（粘贴） | 密文 / 日志片段 | 无密钥求解 → 零宽 → 空白 → 乱码 → Base64→压缩 → **Base64→压缩包（RAR/ZIP/7z）/ 十六进制→文件（PY/PYC）** → 按字符集自动追加社核 / 八卦 / 盲文 / 佛曰 / 摩斯 / 哈希识别 |

工程约束：**单步 15 秒超时**（大图逐像素或 WASM 未就绪不会拖死整条链，标记「超时」继续跑下一步）；判决层会抽取 `flag{...}` 与凭据字段并按分值排序，同时过滤「未发现 / 未解出」这类否定行，避免把「没找到」当成线索。

### AI 解题助手（`#/ai`）

> 顶栏一级导航「AI 审计」/ 左侧图标轨「AI」（`#/ai`）。按 CTF 解题智能体的纪律工作，并内置开源技能库 **ctf-skills**（SKILL.md 模板仿 AntiFox / agentskills.io）。模型由用户自己填（OpenAI 兼容接口），默认 DeepSeek；**没有 Key 时其余 194 个操作完全不受影响**。

| 模块 | 说明 |
| --- | --- |
| 解题纪律 | 系统提示词合并解题智能体定义：侦察 → 分诊 → 解题 → 验证 flag；flag 纪律（必须来自实际产出、不许猜、多候选取最确定并排除其余）；反自欺（活性对照、不夸大、脚本能从附件一路跑到 flag）；题解固定五段（📌 / 💡 / 📝 / ✅ / ⚠️）不增不减、不伪造水印；六行汇报模板 |
| 技能库（11 技能 / 105 参考文档） | `data/ctfskills.js`（约 218 KB）内嵌开源 ctf-skills（ljagiello/ctf-skills，MIT）全部 11 份 `SKILL.md` 全文：`solve-challenge` 调度总纲 + ctf-misc / crypto / web / reverse / pwn / forensics / osint / malware / ai-ml / writeup，结构为 YAML frontmatter + 正文要点 + 参考文档目录（仿 AntiFox 的 `skills/<name>/SKILL.md` + 参考文件模板）。`data/ctfrefs.js`（约 2.2 MB）存 105 份参考文档全文（约 222 万字）。**两级按需**：打开 AI 页才加载索引，参考文档只在勾选或模型 `[[LOAD: 分类/文件.md]]` 请求时才动态 import，常规页面不加载 |
| 自动分诊 | 纯本地关键词打分（如 RSA / 共模 / 密文 → Crypto；pcap / 日志 / 内存 → Forensics；栈溢出 / ROP / libc → Pwn；压缩包 / 二维码 / Base64 → Misc）。每次请求先注入 `solve-challenge` 调度总纲，命中方向再补对应方向的 `SKILL.md` 全文并显示方向徽标；也可手动指定 10 个方向、WP 题解模板或 solve-challenge。`ai` / `id` 这类两字母 ASCII 词单独降权，避免误伤 |
| 参考文档按需加载 | 右侧「参考文档」卡片按当前方向列出文档目录：勾选即附加到后续请求（总字数上限约 36 万字，记在 `ebmisc.ai.refs.v1`，回复上显示「参考 N 份」徽标）；也可不勾选，由模型在回复末尾输出 `[[LOAD: 分类/文件.md]]`，前端自动载入全文并续答（最多 2 轮），未知路径会清理指令并提示未找到。右上角「技能库」弹窗可浏览 11 个 `SKILL.md` 正文与 105 份文档说明，并一键设为当前方向 |
| 对话 | 流式输出（SSE）、`reasoning_content` 思考过程折叠显示、停止生成、重新生成、复制 Markdown、代码块一键复制、flag 自动高亮、多轮历史（最后 30 轮，输入预算约 11 万字符自动截断更早消息）、配置与历史会话只存本机 `localStorage` |
| 历史会话 · 自动保存 | 多会话历史：按首条提问自动命名，用户消息发出即落盘（生成期间刷新也不丢），回复完成后再更新；侧栏「历史会话」按最近更新倒序列出标题 / 时间 / 问数 / 条数，支持「＋ 新对话」开空白会话、点击旧会话切回继续追问（带上完整上下文与思考过程徽标）、单项删除，「清空对话」删除当前会话；存 `ebmisc.ai.sessions.v1`（`{v, activeId, sessions:[{id,title,createdAt,updatedAt,messages}]}`，上限 30 会话 × 每会话 60 条，超过约 320 万字符自动丢最旧会话），旧版单会话 `ebmisc.ai.chat.v1` 首次打开自动迁移；启动时恢复上次激活的会话，刷新 / 重开浏览器后历史仍在 |
| 本地工作台工具调用 | 模型在回复末尾输出 `[[CALL: {"tool":...}]]`（每行一条合法 JSON）即可调用本机工作台，由浏览器本地执行并把真实结果以「【本地工作台调用结果】」作为 user 消息回传续答（每轮最多 3 条、最多自动续答 4 轮）：`run` 执行 85 个文本类操作（decode / encode / run，可带 params）；`auto` 一键求解；`search` 搜操作库与套路手册；`evidence` 读本机证据链（`main.js` 传 `evidenceList` 回调）；`open` 打开白名单页面（#/home、#/ops、#/op/<id>、#/cat/<id>、#/kb、#/onestep、#/scripts、#/tools、#/localtools）；`mcp` 调用「AI 设置 → MCP」启用的服务器工具（经本机 `POST /api/mcp/call` 真实执行，text / image / resource / structuredContent 结果回传续答）。系统提示词自动追加「本地工作台工具」章节与 85 个可执行操作 id 目录（来自注册表，随操作增减自动更新）；108 个文件类操作不能代调并给出改用指引；未知 id 给相近操作、非法 dir / select 参数 / 越界 / JSON 写坏均返回错误卡并自动续答修正；记录存会话消息 `calls:[{tool,label,arg,ok,ms,out,cut,err}]`；回复下方渲染可展开的「本地工作台调用」卡片（输入 / 真实输出 / 耗时），消息带「本地调用 N」徽标；AI 页侧栏新增「本地工作台工具」卡片 |
| 与操作台联动 | 任意操作页输出区右上角「AI 解读」（文本操作与文件操作都有）：把操作名、文件名、输入（≤6 千字）、输出（≤1.6 万字）打包为「操作台上下文」，跳到 AI 页并挂成可移除的上下文徽标；发送时附在用户消息前。也可在 AI 页用示例卡快速起草题面 / 卡点 / WP 请求 |
| 模型接口 | OpenAI 兼容 `POST {BaseURL}/chat/completions`；「AI 设置 → 模型」为供应商（API 配置）卡片列表：保存多个供应商（名称 / Base URL / API Key / 模型，存 `providers:[{id,name,baseUrl,apiKey,model}]` 与 `activeProviderId`），点卡片即切换并即时落盘，无需重新输入 Key；「＋ 添加供应商」内联表单支持预设填充（DeepSeek / 硅基流动 / Ollama 本地 / OpenAI）与「测试连接」，保存并启用直接生效；旧配置自动迁移为一个供应商；可调温度、最大输出 token（收在「高级设置」折叠区）；「检测连接」实际发一条 8 token 的 ping 并显示耗时与回复 |
| AI 设置 · 自定义 Skills | 「AI 设置」弹窗三标签（模型 / 技能 Skills / MCP）。技能标签支持新建、编辑、删除、导入 `SKILL.md`（解析 YAML frontmatter 的 `name` / `description`，其余为正文；≤200 KB）、启用 / 停用与「自动注入」；保存后写入 `ebmisc.ai.cfg.v1` 的 `customSkills:[{id,name,desc,body,enabled,auto}]`，输入框技能下拉追加「自定义 · 名称」，选择后注入正文；勾选自动注入的技能在任何方向 / 自动分诊下都追加到系统提示（已选同一技能时不重复注入）；「技能库」弹窗同步列出自定义技能并提供「在 AI 设置中编辑」入口。内置 ctf-skills 保持不变 |
| AI 设置 · MCP 服务器 | MCP 标签支持添加 Streamable HTTP（URL + 请求头）与 stdio（命令 + 参数 + 环境变量）服务器，存 `mcpServers:[{id,name,transport,url,headers,command,args,env,enabled,tools,serverInfo}]`；「检测 / 获取工具」或表单内「测试连接并获取工具」调 `POST /api/mcp/tools` 并缓存工具清单（名称 / 说明 / inputSchema）；启用服务器的工具以「工具名（参数*:类型）— 说明」写入系统提示，模型用 `[[CALL: {"tool":"mcp","server":"<id>","name":"<工具名>","args":{…}}]]` 经 `POST /api/mcp/call` 真实调用，结果（text / image / resource / structuredContent）回传续答并在调用卡片展示；需要本机服务在线，静态托管会给出明确错误；配置只存本机 |
| 本机代理 | `serve.mjs` 与 `Start.py` 均新增 `POST /api/ai/chat`：校验 `http/https`、8 MB 请求体上限，把 `{baseUrl, apiKey, payload}` 转发给上游并按块原样流式回传（`X-Eb-Ai-Proxy: node/python`，`Accept-Encoding: identity` 防二次压缩错乱；客户端断开即中止上游）。纯静态托管（405/501/404 或返回 HTML）时前端自动回退浏览器直连 |
| 边界 | 模型没有系统 shell / 文件系统权限：系统命令与脚本仍由用户本机执行；但可通过「本地工作台工具调用」直接调用本工作台的文本类操作（本机浏览器执行、零外发），文件类操作仍需用户在操作台拖入附件后执行。不要把敏感原始文件整份贴进对话。ctf-skills 上游有 2 个被引用但不存在的文档（`ctf-web/field-notes.md`、`ctf-malware/scripts-and-obfuscation.md`），`[[LOAD:]]` 请求它们会明确提示未找到 |

### 编码与文本

| 分类 | 数量 | 包含操作 |
| --- | --- | --- |
| Base 系列 | 17 | Base16/32/32hex/32 Crockford/36/58/62/64（自定义字母表）、Ascii85、Base91、Base100（表情）、自定义字母表 Base-N、Base64 隐写提取、Base64 大小写爆破、**Base45（RFC 9285）**、**Z85（ZeroMQ）**、**Base64 → gzip/zlib 递归还原** |
| 文本 / 传输编码 | 13 | URL、HTML 实体、Unicode 转义、UTF-7、Quoted-Printable、uuencode、XXencode、文本↔二进制串、编码嗅探（UTF-8/GBK/UTF-16）、Data URI、**乱码还原（mojibake，6 条路径自动打分）**、**ROT 家族（5/13/18/47/8000，自逆）**、**键盘布局互换（QWERTY↔Dvorak）** |
| 花式 / CTF 编码 | 18 | 摩斯（含点划二进制自动回退）、培根、A1Z26、敲击码、云影 01248、元素周期表、键盘错位、键盘坐标/九键、DNA、栅栏（分组+W 型）、Brainfuck 解释器、Ook!、猪圈对照、本土编码识别、**盲文（U+2800 六点）**、**BWT 变换/逆变换**、**北约音标字母**、**金甲虫密码** |
| 中文 / 本土编码 | 7 | 区位码（GB2312 反查）、汉字↔Unicode 码点、汉字↔GBK 十六进制、中文电码速查、**与佛论禅 / 佛曰（V1「佛曰」+ V2「如是我闻」，AES-256-CBC + 7z/LZMA1，可反编）**、**社会主义核心价值观（兼容上游随机 duo 编码）**、**八卦编码（符号 / 卦名两式）** |
| 进制 / 字符集 | 5 | 任意进制、文本↔10/8 进制、时间戳（含 FILETIME/Chrome）、IP↔整数、颜色码 |
| 识别 / 分析 / 爆破 | 9 | 一键自动解题（无密钥古典求解）、凯撒/ROT 爆破、Atbash、维吉尼亚、字频/IC/熵、零宽字符隐写（330k 4 进制 / 2 字符 / 3·5 字符集自动探测与打分，文本与二进制双模式，可反向编码）、空白字符隐写、文本体检、**钓鱼邮件研判（.eml 认证链 / 伪造迹象 / URL / 附件 / 话术）** `*` |
| 哈希 / 校验 | 7 | MD5、SHA 家族、CRC32/Adler32、HMAC-SHA256、哈希类型识别、文件哈希 `*`、**CRC32 碰撞爆破（zip 只留 CRC 的经典题，支持批量）** |

### 隐写与多媒体

| 分类 | 数量 | 包含操作 |
| --- | --- | --- |
| 图片隐写 | 8 | LSB 提取 `*`、位平面视图 `*`、色道运算（StegSolve 式）`*`、双图差异/盲水印相减 `*`、JPEG 隐写检测指引 `*`、steghide 提取（WASM，可带字典）`*`、steghide 嵌入（造题）`*`、**鼠标录制脚本 → 点阵 PNG（按键精灵，自动识破右花括号镜像末笔）** `*` |
| 图像分析 / 取证 | 6 | PNG 块解析 `*`、PNG 宽高修复/爆破 `*`、JPEG 结构与 EXIF `*`、RGB 矩阵出图（三元组 → PNG）、**ZigZag 扫描重排（ISCTF2025「小蓝鲨二维码」一类，可翻转/双向）** `*`、**通道运算 / 颜色反转（反色、灰度、二值化、R↔B、单通道抽取）** `*` |
| 二维码 / 条码 | 3 | 二维码/条码解码（zxing-wasm）`*`、二维码结构分析 `*`、**批量二维码识别（ZIP 多图按自然序解码并拼接）** `*` |
| 音频隐写 / 分析 | 7 | WAV 结构 `*`、音频 LSB `*`、频谱图（伪彩 PNG 输出）`*`、MP3 帧/ID3/尾部 `*`、音频路线图、**MP3Stego 提取（自动口令，纯 JS SHA-1 + DES/3DES，解出即报 flag）** `*`、**音频摩斯自动提取（包络 + 点划聚类 + WPM 估算，可反相）** `*` |
| 动画 / 视频帧 | 4 | APNG 帧提取 `*`、GIF 帧提取与时序 `*`、GIF 结构速览 `*`、GIF 帧差图 `*` |

### 文件、流量与取证

| 分类 | 数量 | 包含操作 |
| --- | --- | --- |
| 文件格式 / 结构 | 15 | 魔数识别 `*`、strings（ASCII/UTF-16LE）`*`、区块熵图（binwalk 式）`*`、内嵌文件雕刻 `*`、hexview `*`、**十六进制修补 `hex-patch`（按偏移写入字节 / 文本并导出新文件，改文件头 / 宽高 / CRC 的 010 Editor 式核心）** `*`、PE 头 `*`、ELF 头 `*`、PNG 尾部剥离 `*`、文件拼接（造题/复现）`*`、终端录像 ANSI 渲染（asciinema/script 重放）`*`、**SVG 隐藏内容扫描** `*`、**十六进制 → 文件（PY/PYC 还原 + pyc magic/头部/内嵌字符串）**、**隐藏数据提取修复（0x25 长度 + 0x2D zlib / 全流扫描）** `*`、**图片时间戳转 ASCII（ZIP 扩展时间 / 时间戳列表）** `*` |
| 压缩 / 归档 | 15 | ZIP 结构/伪加密判定（逐条试解验证）`*`、伪加密一键修复 `*`、条目解压 `*`、中央目录错位重建 `*`、**全格式清单 / 解包 / 口令爆破 / 校验（内置 7-Zip 引擎）** `*`、本机 7-Zip 解包、RAR/7z 破解指引、**裸流解压** `*`、**Base64 → 压缩包（RAR/ZIP/7z 自动解）**、**套娃 ZIP 逐层解压（clue 钥匙，纯 JS ZipCrypto）** `*`、**嵌套压缩包递归解压（ZIP/AES/RAR/7z，自动猜「口令=文件名」）** `*`、**同质文件归档分析（499 个同名 txt / 音符题）** `*` |
| 文档 / 办公文件 | 3 | PDF 结构与内嵌对象 `*`、Office(OOXML) 拆包 `*`、旧版 OLE 文档串提取 `*` |
| 流量分析 | 14 | **流量情报速览（网址含义 / 文件地址 / 工具指纹 / 口令凭据 / 命令回显 / flag）** `*`、总览/协议统计 `*`、HTTP 对象提取 `*`、TCP 流导出 `*`、DNS 提取 `*`、WebShell 特征识别 `*`、全流量 strings `*`、WebShell 流量解密 `*`、**主机画像 / 会话矩阵** `*`、**字节级对象导出** `*`、**TLS 指纹与证书** `*`、**扫描 / 爆破识别** `*`、**流量一把梭（自动分流 + 情报速览并入打分）** `*`、**流量自动找 flag（全流 + URL/Base64 + 情报速览合并）** `*` |
| 协议 / 隧道 | 6 | ICMP 载荷/隧道 `*`、USB HID 键盘还原 `*`、**USB 鼠标轨迹还原（输出 SVG，鼠标画字题直接出图）** `*`、**明文协议凭据（FTP/SMTP/POP3/IMAP/Telnet/Redis，邮件导 .eml）** `*`、**DNS 隧道还原（子域熵 / 唯一度判定 + base32·base64·hex 自动解码）** `*`、**隐蔽信道扫描（ICMP 载荷、非标端口 ASCII、HTTP 头夹带、DNS TXT）** `*` |
| 日志分析 | 10 | Web 日志统计 `*`、日志时间线/分帧外传 `*`、**日志格式识别 / 归一化** `*`、**认证日志分析（SSH / systemd）** `*`、**攻击链重建（五阶段）** `*`、**时间桶直方图** `*`、**UA 指纹** `*`、**上传 / 落地 / 外传识别** `*`、**JSON 日志字段聚合** `*`、**取证溯源分析（Web / 认证 / Windows / pcap 统一溯源：嫌疑 IP 排名 + 时间线 + IOC）** `*` |
| 内存 / 镜像取证 | 2 | 镜像格式识别 `*`、镜像字符串快筛 `*` |
| Windows 取证 | 2 | EVTX 快读 `*`、Windows 痕迹清单 |
| 序列化 / 数据 | 4 | NBT 解析 `*`、MCA 区块扫描 `*`、Protobuf 裸解析 `*`、JSON 美化/取字段 |

### 辅助

| 分类 | 数量 | 包含操作 |
| --- | --- | --- |
| 口令 / 字典 | 5 | **ZIP 加密自动爆破（工作台一条龙入口：伪加密自动带校验修复 → ZipCrypto 字典 / 6 位数字 / 4 位数字 → AES 走内置 7-Zip 字典 / 0000-9999 掩码；投放即自动开跑，命中即解出文件并标出 flag）** `*`、ZIP 字典爆破（ZipCrypto，成功后自动 inflate）`*`、**ZipCrypto 掩码爆破（数字/字母 × 位数穷举，6 位数字约 0.5 秒）** `*`、hashcat/John 命令生成、字典生成器 |
| 沙箱 / 脚本速查 | 1 | Python/Jinja/JS 沙箱绕过速查 |
| 套路手册 | 32 条 | 杂项通用解题流程 + **压缩包（RAR/7z/固实/ZIP-AES 内置引擎）**、APNG 眼皮字、GIF 帧、Base64 隐写、三重编码、Base100、ZIP 套娃/伪加密、Minecraft、USB 流量、冰蝎/哥斯拉、ICMP、日志外传、Office 隐藏、LSB、音频频谱、**钓鱼邮件 .eml**、**脚本库剩余题（批量二维码 / 时间戳 / 鼠标脚本 / 隐藏 zlib）**、**AI 解题助手（自带模型接口 / 技能注入 / 操作台上下文）** 等套路 |
| 本地工具索引 | 44 条 | `data/tools.js`：按 Misc 目录里的本地工具整理的「工具名（下方为下载网址）/ 路径 / 用途 / 要点 / 本工具替代项」；36 条有官方或发布页外链，8 条随盘自带脚本标注无官方下载页 |
| 本地工具检查 | 16 款 | `data/localtools.json` + `src/ui/localtools.css`：独立页面 `#/localtools`（顶栏导航「工具索引」右侧入口），`/api/localtools` 自动探测本机 010 Editor / Wireshark / Stegsolve / CyberChef / Audacity / 7-Zip / exiftool / pngcheck / Volatility 3 / FTK Imager / QR Research / DeepSound / HxD / CTF-NetA / ToolsFx / 随波逐流；双列卡片布局（≤820px 单列），每款给出用途解析、官网 / 下载链接、快捷说明、可跳转的核心替代 op 与「进阶留在桌面软件」边界；缺失项支持手动连接 / 重置 |
| 脚本库 · Misc | 39 条 | `data/scripts.js`：桌面「脚本」目录的 Misc 脚本索引（名称 / 路径 / 解决的问题 / 要点 / 本工具对应操作），**39/39 全部内置为浏览器原生操作**（无需本地 Python；单条脚本可对应多个内置操作） |

---

## 四、目录结构

```
通用杂项工具箱/
├─ index.html               应急响应台外壳：顶栏（品牌 / 一级导航 / 搜索 / 案卷号）+ 左侧 68px 图标轨 + 工作区 + 底部状态栏（含 file:// 兜底说明）
├─ Start.py / Start-Windows.bat
├─ serve.mjs                零依赖 Node 静态服务（没 Python 时的离线兜底；含 /api/ai/chat 流式转发代理、/api/localtools 本地工具探测与 /api/mcp 工具调用）
├─ tools.conf.json          本机工具路径（面板「连接」时写入；仓库内为空，首次启动自动探测）
├─ LICENSE                  MIT（主体）+ 第三方组件许可清单
├─ .gitignore               忽略规则（系统垃圾 / 缓存 / 打包产物）
├─ .gitattributes           换行策略：仓库内 LF，`*.bat` 强制 CRLF，wasm/exe/dll 标 binary
├─ tools/python/            随包便携 Python 3.12.10（python.exe + 标准库，约 22 MB；删掉则回落到系统 Python）
├─ tools/7zip/              随附 7-Zip（7z.exe + 7z.dll；删掉则回落到 PATH / 安装目录）
├─ src/
│  ├─ main.js               路由、顶栏/图标轨导航、工单式操作台、操作库目录、指挥板首页、证据链与判定、搜索、拖拽分派
│  ├─ ai.js                 AI 解题助手：系统提示词、ctf-skills 技能注入与自动分诊、参考文档按需加载（[[LOAD:]] 自动续答）、本地工作台工具调用（[[CALL:]] 自动执行续答 + 调用卡片）、流式对话、历史会话多会话保存、技能库/设置弹窗、Markdown 渲染
│  ├─ version.js            版本号 VERSION、计数规则与更新记录 CHANGELOG（左侧「环境」上方版本入口）
│  ├─ core/
│  │  ├─ registry.js        分类表 + 注册表 + 搜索 + 统计
│  │  ├─ run.js             参数合并、方向调度、文件上下文
│  │  ├─ util.js            字节/hex/base64/CRC/MD5/digest/inflate/bytePreview
│  │  ├─ dropfile.js        拖入文件的统一识别（魔数 / 文本判定 / 编码 / 推荐操作）
│  │  ├─ base.js text.js fancy.js cn.js radix.js analyze.js hash.js
│  │  ├─ imagefmt.js qr.js audio.js           图片/音频/二维码
│  │  ├─ filefmt.js archive.js document.js     文件结构、压缩包、文档
│  │  ├─ traffic.js log.js guide.js            流量、日志、取证指引
│  │  ├─ serialize.js extras.js smart.js       序列化、杂项增强、一键求解编排
│  │  ├─ solver.js                            古典密码求解引擎（凯撒/仿射/维吉尼亚/栅栏/单表替换…）
│  │  ├─ zerowidth.js                        零宽字符隐写（330k 兼容的 4 进制算法 + 字符集/模式自动探测）
│  │  ├─ aes.js                               纯 JS AES（128/192/256，ECB + CBC + PKCS#7）
│  │  ├─ buddha.js                            与佛论禅（V1 佛曰 / V2 如是我闻，含 7z + LZMA1 解码）
│  │  ├─ miscscripts.js                       桌面脚本移植：乱码还原 / ANSI 录像 / 裸流解压 / CRC 爆破 / RGB 出图 / WebShell 解密 / 音频摩斯
│  │  ├─ zipdeep.js                          深层 ZIP：中央目录错位重建 + ZipCrypto 掩码爆破
│  │  ├─ archive7z.js                        内置 7-Zip WASM：全格式清单/解包/口令爆破/校验（RAR·固实·ZIP-AES）
│  │  ├─ onestep.js                          分方向「一键解题」：链式调度已注册操作 + 判决层抽 flag/凭据 + 超时保护
│  │  └─ wasmtools.js                          steghide WASM 封装
│  └─ ui/app.css  ui/icons.js  ui/envPanel.js  ui/envPanel.css  ui/ai.css  ui/version.css  ui/localtools.css  ui/dropzone.js
├─ data/tools.js  data/kb.js  data/scripts.js  data/localtools.json  data/ctfskills.js  data/ctfrefs.js   （工具索引 / 套路手册 / 脚本库 / 本地工具检查目录（16 款工具用途·快捷说明·核心 op 映射·探测路径） / ctf-skills 11 份 SKILL.md + 105 份参考文档，仅 AI 页按需动态载入）
└─ public/wasm/{zxing,steghide,7z}           7z/ 为 7-Zip 26.00 的 7zz WASM 构建（含 License.txt / unRarLicense.txt）
```

---

## 五、环境面板（图标轨底部「环境」）

与《通用密码学工具箱》工作台同一套设计：点左侧图标轨底部的「环境」展开浮层（锚定顶栏右侧、自动适配视口高度）、点开才检测、面板顶部固定声明「以下信息仅本地显示、绝不外发」。

| 分节 | 内容 |
| --- | --- |
| 运行形态 | 本地模式（Start.py 已连接）/ 服务端模式（接口不可用，给替代说明）/ 纯文件模式（file:// 警示） |
| 浏览器 | UA、语言、逻辑核心、设备内存、视口与 DPR；能力位 WASM / SharedArrayBuffer / Worker / OffscreenCanvas |
| 系统 / 本机工具 | 平台、主机名、运行时架构；Python / Node.js / 7-Zip / FFmpeg 的版本、实际可执行路径与状态标签（**随包内置** / 运行时 / 已连接 / 已检测 / 未连接）——路径落在本目录 `tools/` 下的会被标成「随包内置」 |
| 连接本机工具 | 每行右侧按钮：未检测到显示「连接」，自动检测到的显示「指定」，已手动连接的显示「更换」。弹窗内可手填可执行文件或安装目录，也可点「自动检测」按 环境变量 → PATH → 常见安装目录 扫描；连接时会实际运行一次取版本，成功后路径写入 `tools.conf.json` |
| 外观 · 界面风格 | **4 套模板级版式**（2×2 卡片，带迷你预览）：`04` 应急响应证据链（默认，炭黑+红/青绿）、`01` SOC 作战室（深海蓝+青信号，网格态势底纹、分段式面板标题）、`02` 终端 Kali · Tmux（紫黑荧光、全等宽终端排版、tmux 色块状态栏、扫描线底纹）、`03` 专业工具三窗格（冷灰+橙色强调、深色菜单栏与状态栏、桌面工具质感）。切换整套字体/边框/顶栏/面板结构/状态栏，并自动切到该模板的签名昼夜主题；持久化到 `localStorage` `ebmisc.style`，首屏前即应用不闪烁；切换时恢复模板签名配色，之后仍可叠加下方「主题配色」。每套均支持暗/亮两种主题变体。**同时经 `/api/prefs` 自动保存到本机 `ui.conf.json`**，「外观 · 保存」显示保存时间，重开工作台（换端口 / 换浏览器）自动恢复 |
| 外观 · 昼夜 | 三态等宽段控：跟随系统 / 亮色 / 暗色（跟随系统时监听系统主题变化）；顶栏不再单独放主题按钮，切换统一收在此处 |
| 外观 · 主题配色 | 复刻参考工作台的**整套换肤**：**M3 调色板**（谷歌蓝、常青、薰衣草、暖阳、石墨）、**国风系列**（曜金 VIP、夜青瓷、紫檀、松烟、宣纸）、**Lovely 系列**（清昼浅蓝、深夜湛蓝、柔樱浅粉、庭芜绿·姜红、东方既白·鸢色、春辰·桃夭粉、挼蓝·绛纱色、林野脉冲、珊瑚警报、霓虹频谱、小小火花、深海薄荷绿、午夜蓝紫、咖棕焦糖、墨绿玫瑰），共 24 个预制色卡（双色项以斜切双色圆点表示）+ 自定义取色 + 恢复默认。切换时一次替换 `--primary` 家族与 `--bg / --surface-1..4 / --on-surface / --outline*` 全套令牌，整页底色随色相偏移；红/绿/黄语义色保持不动 |
| 外观 · 动效 | 减弱动效开关（写入 `html.reduce-motion`，全局压缩过渡与动画） |
| 外观 · 保存 | 位于界面风格下方：切换风格 / 昼夜 / 主题配色 / 动效即自动保存到本机 `ui.conf.json`（状态显示「已保存到本机 ui.conf.json（时:分:秒）· 重开工作台自动恢复」），也可点「立即保存外观」手动保存；**每次打开工作台时先 `await GET /api/prefs` 读回保存的外观（最长 1.6 秒，失败退回 `localStorage`），恢复完成后页面才显示并首次渲染**（启动期间 `html.is-preboot` 暂时隐藏 body，2.6 秒兜底防空白），换端口 / 换浏览器也先恢复再渲染、首屏不闪默认模板；纯静态托管无本机服务时提示「外观只保存在当前浏览器」，行为退回 `localStorage` |
| 重置 | 一键重置程序：二次确认弹窗 → 清 localStorage / sessionStorage / Cookie / Cache Storage / Service Worker，并把本机 `ui.conf.json` 的外观恢复默认 → 强制刷新 |

懒检测：面板打开时才请求 `/api/env`（1.4s 超时），关掉即停，不影响首页加载；点面板外或按 `Esc` 关闭。

### 压缩包：内置 7-Zip 引擎是默认路线

`压缩 / 归档` 下 4 个「内置 7-Zip」操作把 7-Zip 26.00 编译成 `7zz.wasm` 直接跑在浏览器里，**不需要本机装 7-Zip、不经过任何服务端接口**：

| 操作 | 能力 |
| --- | --- |
| 全格式清单 | `l -slt`：条目、大小、CRC、方法（`v6:128K:m0` 之类）、加密标记、固实块、分卷号 |
| 全格式解包 | `x`：RAR / RAR5、7z、固实包、ZIP（AES-256 / ZipCrypto）、GZIP、BZIP2、XZ、ZSTD、TAR、CAB、ISO、DMG、WIM、RPM、DEB、XAR、CPIO、LZH、MSI、NSIS、VHD… 支持口令与 `-i!` 条目过滤 |
| 口令爆破 | 字典（每行一个）+ 掩码（`?d ?l ?u ?a ?s ?h ?H`，`??` 转义问号），在 worker 内循环 `t` 验证，命中即用该口令解出内容 |
| 口令 / 完整性校验 | `t`：不落盘，只回「完整 / 口令错 / 数据损坏」 |

实现要点：wasm 与 worker 都在 `public/wasm/7z/`，模块单例复用（初始化约 10 ms）；一次口令爆破只在主线程与 worker 之间传一次包体，循环在 worker 内部完成 —— 40 MB 的包跑 240 个口令不会传 240 次；单次输出上限 256 MB、单文件 64 MB，超出只在清单里报大小。

实测（CDP 驱动真实无头 Chrome，非虚拟时钟）：

| 样本 | 结果 |
| --- | --- |
| RAR5 明文包（40 KB，含随机二进制） | 45 ms 解出 2 条目，正文 `flag{wasm_7z_ok}` |
| RAR5 加密包（`-ma5 -p123`） | 正确口令 29 ms 解出；错误口令 code=2，0 字节占位文件被丢弃 |
| 7z 固实 + 头部加密（`-ms=on -mhe=on -p123`） | 35 ms 解出，40 KB 二进制字节级一致 |
| ZIP AES-256（`-mem=AES256`） | 5 ms 解出（原纯 JS 实现做不到） |
| 口令字典爆破（4 条候选，`t` 模式） | 3 次尝试 47 ms 命中 `123` 并自动解包 |

### 本机 7-Zip 通道（超大包备用）

页面内存有限，几百 MB 以上的包更适合交给本机 7-Zip：`压缩 / 归档 → 本机 7-Zip 解包` 会把包 POST 到 `POST /api/7z/extract`，解包在系统临时目录完成、结束即删；单包上限 96 MB，单条目回传 12 MB、合计 48 MB。本目录自带 `tools/7zip/7z.exe`，默认已可用。

若 `tools/7zip/` 被删掉，可在「环境」面板手填路径或点「自动检测」（环境变量 → PATH → 常见安装目录），结果写进 `tools.conf.json`。


## 六、操作台怎么用

- **方向切换**：双向操作有「编码 / 解码」段控；单向（哈希、分析）自动隐藏。
- **按行批量**：勾选后每行独立执行，输出按行对应，适合批量解一串密文。
- **文件槽**：拖入或点击选择；`双图差异` / `双图盲水印` 类操作会显示第二个槽位。
- **结果动作**：复制、下载、作为输入回填（继续下一步）、直接跳转到相关操作页。
- **快捷键**：`Ctrl/⌘ + K` 打开搜索面板，支持中文名、英文 id、标签、描述混合匹配。
- **AI 解读**：每个文本 / 文件操作页的输出区右上角都有「AI 解读」，把操作名、输入与输出一键送入「AI 解题助手」（见下）。

### 界面模板：应急响应台 · 证据链（IR CASE FILE）

全站默认采用「应急响应证据链」模板（`data-style="ir"`）：**炭黑底 + 红（主操作）/ 琥珀（关注）/ 青绿（命中）状态色**，等宽字体承载编号与路由，亮/暗两套主题。**四套模板级版式都可在「环境 → 外观 · 界面风格」一键切换**（`html[data-style="ir|soc|kali|analyst"]`，详见第五节），并可在其上继续叠加 24 套主题配色与自定义取色。

**四套界面风格模板：**

| 编号 | 模板 | 气质 | 版式差异 |
| --- | --- | --- | --- |
| `04` | 应急响应证据链（默认 `ir`） | 炭黑 · 红 / 青绿 | 工单头 `OP-xxxx`、证据链表、判定条、底部状态栏 |
| `01` | SOC 作战室（`soc`） | 深海蓝 · 青信号 | 网格态势底纹 + 径向辉光、青色扫描线选中态、面板标题前发光方点、等宽导航标签、青色主行动按钮、方形检查点 |
| `02` | 终端 Kali · Tmux（`kali`） | 紫黑 · 荧光多色 | `--font` 整体切等宽、顶栏选中项为紫底反色块、卡片标题 `▸` 提示符、虚线紫边判定卡、扫描线底纹、状态栏色块化（READY 绿底黑字） |
| `03` | 专业工具三窗格（`analyst`） | 冷灰 · 橙强调 | 墨蓝菜单栏式顶栏 + 顶栏内深色搜索框、直角细边卡片、面板标题前蓝色方点、橙色主按钮与工单顶边、深色桌面状态栏 |

样式层写在 `src/ui/app.css` 末尾，令牌选择器用 `html[data-theme="dark"]:where([data-style="…"])` 保持 `(0,1,1)` 优先级：既能盖过基础主题，又能被运行时追加的「主题配色」覆盖层叠加；切换风格时会清除配色覆盖层并自动应用该模板的签名昼夜主题（`ir/soc/kali` → 暗色，`analyst` → 亮色）。

| 区域 | 结构与行为 |
| --- | --- |
| 顶栏 | 品牌方块（点击回指挥板）+ 一级导航 7 项（指挥板 / 操作库 / 一键解题 / AI 审计 / 脚本库 / 套路手册 / 工具索引，带计数）+ 全站搜索（`Ctrl+K`）+ 案卷号 `CASE #EB-YYYYMMDD-01`（按当日日期生成） |
| 左侧图标轨 | 68px 窄轨（图标 22px、文字 11px、按钮 56px 高）：看板 / 操作库 / 解题 / AI / 手册 / 脚本 + 底部「环境」上方**版本按钮**（显示当前 `v1.3.0`，点开版本更新记录）与「环境」（打开环境面板；窄屏可收起） |
| 指挥板 · 首页 `#/home` | 左侧「任务流 PLAYBOOK TIMELINE」四步时间线（环境自检 → 最近证据 → 样本投递求解 → AI 审计）+ 证据分类 chips；右上 **FLAG 判定卡**：命中时大号显示 flag、来源操作、耗时与「源输出已校验 ✓」，未命中时 `WAITING` 空态；右中「样本投递 · 快速工单」（输入框 → 一键求解 / 深度 1–4 层 / 样例 / 清空 / 拖入框）；下方「求解结果」与「证据链 EVIDENCE CHAIN」表格（时间 / 操作 / 输入摘要 / 输出摘要 / 判定依据 / 判定，点击操作 id 跳回对应工单） |
| 证据链 | 每次执行自动记一条到 `localStorage`（`ebmisc.evidence.v1`，上限 40 条，仅存本机）：一键求解、操作台执行与「记入证据链」都会写入；flag 判定用统一正则（`flag/ctf/iscc/hbctf/nssctf/key/pass/secret…{…}` + 泛化 `xxx{…}` 并排除代码关键字）；含高危/可疑/告警词而无 flag 记为 `watch`，其余为 `hit`；可一键「清空证据链」 |
| 操作库 `#/ops` 与 `#/cat/:分类` | 全站操作目录：关键词搜索 + 范围（全部 / 收藏 / 最近）+ 分类 chips（含「全部分类」与各分类计数），列表行显示图标、名称、FILE 徽标、描述与原样 op id，点击进工单 |
| 操作台（工单式） | 面包屑 + 工单头（`工单 OP-xxxx` 由 op id 哈希生成、类型、`CAT / ID / STATUS` 三元组，执行后 STATUS 变为 `RUNNING → FLAG / DONE / ERROR`）；参数区、输入/输出双栏（INPUT / INPUT EVIDENCE、OUTPUT / EVIDENCE OUTPUT）；输出下方判定条显示 flag / 风险信号 / 耗时与字符数，动作条固定为「AI 审计 / 复制输出 / 回填输入 / 记入证据链」（文件类同结构单栏输出） |
| 底部状态栏 | `● READY`、`OPS 194`、`SCRIPTS 39/39`、`KB 32`、`FLAG ×N`（去重 flag 数）、当前路由、`杂货铺 · 通用杂项工具箱 · 零外发 · v1.3.0`；执行期间显示 `● RUNNING` |
| 版本更新记录 | 左侧图标轨「环境」上方的版本按钮（`#btnVer`）打开弹窗：当前版本、计数规则（基线 `v1.0.0`，一次优化 / 修复末位 +1，满 10 次进位：`1.0.9 → 1.1.0`）与全部更新条目（倒序，含日期、标题、说明）。数据维护在 `src/version.js`（`VERSION` / `CHANGELOG`），样式在 `src/ui/version.css`；版本号同时显示在顶栏品牌副标题、状态栏右侧与 README |
| 工具索引 `#/tools` | 44 条本地工具目录单列展示（搜索（含网址）/ 8 个分组 / 复制路径；每个工具名下方为可点击的下载网址，随盘自带脚本标注无官方下载页）；页头附前往「本地工具检查」的入口；窄宽度下表格在自身容器横向滚动 |
| 本地工具检查 `#/localtools` | 独立页面（顶栏「工具索引」右侧第八项导航）：`/api/localtools` 自动探测 16 款基础解题工具（已连接 / 未检测 / 未探测三态）、已连接进度条与后端标识、全部 / 已连接 / 未检测过滤；双列卡片（≤820px 单列；卡片标题 15px、展开正文 13.5px、快捷说明 13.2px、核心替代按钮 12.8px），展开显示用途解析、官网 / 下载链接（外链新窗口）、路径、快捷说明、可跳转的核心替代 op 按钮与「进阶留在桌面软件」边界；缺失项可填 exe 路径或安装目录手动连接（写 `tools.conf.json`，可重置为自动探测）；静态托管时仍展示目录与核心替代并提示启动本机服务 |

### AI 解题助手怎么用

1. 顶栏「AI 审计」或图标轨「AI」→ 右上角「AI 设置 → 模型」：点「＋ 添加供应商」填名称、OpenAI 兼容的 Base URL、API Key、模型名（可先点预设一键填充：DeepSeek / 硅基流动 / Ollama 本地 / OpenAI；本机接口可留空 Key），点「保存并启用」立即保存并生效，不用再点底部「保存」。之后打开设置直接点其他供应商卡片即可切换，各家的 Key 与模型都各自保留，不需要重新输入。点「测试连接」或底部「检测连接」确认通不通。
2. 供应商列表存在 `ebmisc.ai.cfg.v1` 的 `providers` 与 `activeProviderId`（旧版顶层 `baseUrl/apiKey/model` 首次加载自动迁移并落盘）；配置只存浏览器 `localStorage`，历史会话存 `ebmisc.ai.sessions.v1`（多会话自动保存，按首条提问命名；旧版 `ebmisc.ai.chat.v1` 自动迁移）；不会写进仓库或随导出分发。右侧「历史会话」可新建、切换与删除。
3. 输入框左下角选方向：保持「自动分诊」时，每次先注入 `solve-challenge` 调度总纲，命中方向关键词再补对应方向 `SKILL.md`；也可手动指定 Misc / Crypto / Web / Reverse / Pwn / Forensics / OSINT / Malware / AI-ML / WP 题解模板 / solve-challenge。
4. 右侧「参考文档」按当前方向列出子文档，勾选即注入全文（上限约 36 万字）；也可以不勾选，让模型在回复末尾输出 `[[LOAD: 分类/文件.md]]`，前端自动载入并续答（最多 2 轮）。右上角「技能库」可浏览全部 11 个 `SKILL.md` 与 105 份参考文档并设为当前方向。
5. 在任意操作页先跑出结果，再点输出区「AI 解读」：AI 页输入框上方出现「操作台 · 操作名」上下文徽标，输入你的问题（不填则默认「请分析以上操作台结果」），`Ctrl + Enter` 发送。流式输出中可随时「停止」，完成后可「复制 Markdown / 重新生成」，代码块右上角单独「复制」。
6. 让 AI 写脚本 / 命令时由你在本机执行（模型没有系统 shell）；但文本类的本地工作台操作可直接让 AI 自己调：回复里的 `[[CALL: ...]]` 由本机浏览器执行（如 `{"tool":"run","id":"base64","dir":"decode","input":"…"}`、`auto` 一键求解、`search` 搜操作 / 套路、`evidence` 读证据链、`open` 打开页面），结果显示在回复下方的「本地工作台调用」卡片（点开可核对真实输入与输出），最多自动续答 4 轮；文件类操作仍需你拖入附件。

> 传输路径：浏览器 → 本机 `http://127.0.0.1:<端口>/api/ai/chat`（`Start.py` 或 `serve.mjs`）→ 你填写的模型接口。若用纯静态托管（没有该接口）则自动回退为浏览器直连模型接口，是否可用取决于对方的 CORS 策略。

### 拖入文件：任何页面都认得出

不需要先想「这个文件该进哪个操作」。把文件拖到页面任意位置，松手即识别：

| 当前位置 | 拖入文本文件 | 拖入二进制文件 |
| --- | --- | --- |
| 文本操作页 | 内容直接填进输入框，回执条说明编码与密文特征 | 弹浮层，列出推荐的文件操作，点一下跳过去并自动挂上文件 |
| 文件操作页 | 同右（统一按二进制处理，除非是纯文本） | 直接载入投放区；类型与当前操作不符时追加一条可跳转的建议 |
| 首页 | 填进一键求解框，附带「直接求解」按钮 | 弹浮层，给出类型、魔数、编码与推荐操作 |
| 分类 / 手册 / 工具索引 | 弹浮层说明结果，停留在原页面 | 同左 |

识别不看扩展名，优先看魔数（60 余种签名），再判内容是不是文本：

1. **魔数**：PNG / JPEG / GIF / WAV / ZIP / RAR / 7z / PDF / PE / ELF / pcap / LZ4 …
2. **文本判定**：BOM → UTF-8 严格校验 → GBK 兜底 → 宽松 UTF-8；结合 NUL 率、可打印率、CJK 占比、控制符占比综合判断
3. **密文提示**：Base64 / 十六进制 / 二进制串 / 摩斯 / DNA / Base85 / URL / HTML 实体 / Unicode 转义 / 零宽字符

判完之后给的是「操作 id」，不是操作名——所以推荐的永远是真实存在的操作，不会出现点了没反应。

拖拽时页面会浮出一层提示，明确写出「松手会发生什么」；拖到窗口外、切走标签页、按 `Esc` 或直接点击页面都会自动收起。浏览器默认的「把文件当页面打开」行为已被全程拦截，误拖不会让你离开当前页。

---

## 七、能力边界（不做的部分，直接给替代路线）

本工具是「浏览器内能安全完成的部分」，以下靠指引而非内置实现，避免引入不可控依赖：

| 场景 | 本工具做法 |
| --- | --- |
| JPEG F5 / OutGuess / JPHide 真实提取 | `JPEG 隐写检测` 给判据 + 对应命令（stegdetect / jphide / f5.jar） |
| ZIP 明文攻击（bkcrack） | `压缩/归档` 给完整命令与已知明文准备步骤 |
| 内存镜像深度取证 | 格式识别 + 字符串快筛，深度分析转 Volatility 2/3 命令模板 |
| RAR / 7z 解密（口令未知） | 口令已知时「本机 7-Zip 解包」直接解开；口令未知仍走 hashcat/john 命令生成 |
| 视频帧深度处理 | 抽帧/帧差；复杂编码转 ffmpeg 模板 |
| 验证码识别、SSTV 等专用解码 | 手册给工具与参数 |
| Playfair / ADFGX / Enigma / Hill 等密钥型古典密码 | 一键求解覆盖无密钥可破的类型；这几类需要密钥或已知明文，操作台给公式与手工推导路径 |

---

## 八、扩展一个新操作

在任意 `src/core/*.js` 里追加即可，UI 自动出现（无需改 `main.js`）：

```js
import { register } from "./registry.js";

register({
  id: "my-op",              // 唯一 id，同时是路由 #/op/my-op
  cat: "fancy",             // 归入哪个分类
  name: "我的编码",
  desc: "一句话说明，会显示在标题下",
  tags: ["自定义", "示例"],
  params: [{ key: "shift", label: "偏移", type: "number", def: 1, min: 0, max: 25 }],
  encode: (t, p) => t,                       // 双向：给 encode/decode
  decode: (t, p) => t,
  // 或单向： run: (t, p, ctx) => "报告文本"
  // 或文件： kind: "file", runFile: (bytes, p, ctx) => ({ text, html, files: [] })
  detect: (t) => 0,         // 一把梭置信度 0..1，可省略
});
```

### 实时更新约定：新解题能力必须同步接入「一把梭 / 一键解题」

以后每新增或增强一个解题功能，同一次改动内必须同步完成下列位置，不允许只加单点操作：

1. **一键解题链**：`src/core/onestep.js` 对应方向的 `DIRS[...].steps()` 加入该步骤（必要时带 `when` 条件），并更新该方向 `desc`。
2. **对应一把梭**：文本类进 `src/core/smart.js` 的自动解码链；流量类进 `pcap-autopilot`（`traffic2.js` 的流量一把梭）；其他文件类进对应 `*-autopilot` / `fileHints`。新功能若产出关键结论，要并入一把梭输出与打分，而不是只留一个跳转提示。
3. **拖入推荐**：`src/core/dropfile.js` 对应魔数 / 类型的 `ops` 列表、`smart.js` 的 `fileHints()` 首位推荐。
4. **首页提示**：`dropfile` / `smart` 的首页读回与建议文案同步更新。
5. **套路手册**：`data/kb.js` 对应主题的首步与 `ops` 列表加入该操作，易错点写清边界。
6. **README**：操作总数（当前 194）、分类计数、一键链描述、已验证项实测记录同步更新。
7. **AI 解题助手**：新能力要在 `src/ai.js` 的 `SYSTEM_BASE` 分诊索引里点名（让模型知道可以直接推荐该功能）；新题型关键词补进 `AUTO_HINTS`；`data/kb.js` 对应套路条目的 `ops` 写清可用的操作名。操作页输出区的「AI 解读」上下文由 `main.js` 的 `opAiContext()` 统一打包，不需要逐个操作改。技能库更新时用生成脚本把 ctf-skills 重新导出为 `data/ctfskills.js`（SKILL.md + 目录）与 `data/ctfrefs.js`（参考文档全文），并保持 `SKILL_OPTIONS` 与 `CTF_SKILL_ORDER` 对齐。本地工作台工具目录由注册表动态生成，新增文本类操作自动可被 `run` 调用；工具协议 / 渲染在 `src/ai.js`（`extractCallDirectives` / `executeToolCall` / `callsHtml` / `formatCallsForModel`），样式在 `src/ui/ai.css` 的 `.ai-calls` / `.ai-tool-list`；`evidenceList` 回调由 `main.js` 路由传入。

---

## 九、已验证项

端到端跑通（Chrome，1440×940，无 console 报错）：

- 一把梭：`ZmxhZ3tiYXNlNjRfY2hhaW59` → `flag{base64_chain}`（score 1.00，1 层）
- 一键求解（solver 引擎）：

  | 题型 | 输入 | 结果 | 耗时 |
  | --- | --- | --- | --- |
  | 凯撒 | shift 3 | `凯撒 位移 -3` 还原原文 | 44 ms |
  | 仿射 | a=5 b=8 | `仿射 a=5 b=8` 还原原文 | 146 ms |
  | 维吉尼亚 | 密钥 LEMON | `密钥=LEMON` 还原原文 | 75 ms |
  | 栅栏 | 4 栏 | `栅栏 栏数=4` 还原原文 | 82 ms |
  | 单表替换 | 随机 26 字母映射 | 还原，个别低频字母仍可能互换 | 286 ms |
  | 键盘位移 | QWERTY 左移一格 | `QWERTY 右移一格` 还原 | 131 ms |
  | 编码 + 古典（套娃） | Base64(凯撒(x)) | `Base64 → 凯撒 位移 -5` 一次解到位，flag 命中 1 条 | 12 ms |
  | 双层编码 | Base64(Base64(x)) | `Base64 → Base64` 自动脱两层 | 6 ms |
  | 十六进制 | hex(flag{…}) | `Base16 / Hex` → flag | 6 ms |
  | 摩斯 | `..-. .-.. .- --.` | `摩斯电码` → `FLAG984J`（确定性映射给 0.5 底分） | 2 ms |
  | 点划二进制（摩斯变种） | 152 字符点划串（`flag{解出来的是gay}`） | `摩斯电码`自动回退：点=1/划=0、空格分组、不补前导零、Unicode 码位 → `flag{解出来的是gay}`（标准摩斯不受影响） | <1 ms |

  评分模型经三次实测校准：逐字母频率似然在「随机 −3.258」与「自然英文 −2.90」之间只有 0.36 的跨度，单独使用会把字母恰好集中在高频区的符号乱码判高（实测 ROT47 乱码 0.803 > 真明文 0.599），因此改为 **完整词命中率为主（0.52）、三元组 0.22、二元组 0.14、词频 0.12**，并对非字母占比加 `0.35+0.65×字母率` 闸门、对无空格长字母串乘 0.5。高自由度解法（维吉尼亚）会过拟合出 bigram 通顺但整词全错的伪解，凭此模型可稳定压回 0.3–0.5，真解落在 0.6–1.0。
- Base64 解码：`aGVsbG8gd29ybGQ=` → `hello world`
- PNG 块：tEXt 取出 `flag{png_text_chunk}`，并识别出 IEND 后 22 字节附加数据 `SECRET_TRAILER_PAYLOAD`
- GIF：8×8 双帧解析并导出 2 张 PNG
- ZIP 加密自动爆破（直接拖 `one-archive`）：ZipCrypto 口令 `123456`（字典）/ `7391`（4 位掩码）/ `804127`（6 位掩码）与 AES-256 口令 `123456`（7-Zip 字典）/ `7391`（7-Zip 0000-9999 掩码，约 8.5 s）全部自动命中并接续解出明文；AES 6 位 `804127` 未命中时约 11 s 干净收尾不误报；bit3 数据描述符的 ZipCrypto 口令校验字节已按 APPNOTE 修正（此前 `dec[11]===dec[11]` 恒真）
- ZIP 加密自动爆破 · 工作台入口 `zip-auto-crack`（真实无头 Chrome CDP，console 0 错误）：明文 `plain.zip` 2 ms 解出 `flag{plain_not_encrypted}`；伪加密 `fake.zip` 2 ms 带校验修复 → 解压；ZipCrypto 字典 `123456` 1 ms / 4 位 `7391` 225 ms / 6 位 `804127` 190 ms；双条目加密包 211 ms 命中 `7391` 并经内置 7-Zip 导出全部 2 个文件（`readme.txt` + `secret.txt`，含 `flag{multi_entry_secret}`）；AES 字典 `123456` 50–106 ms / AES 4 位 `7391` 10.1 s 命中；首页拖入加密 ZIP 的浮层推荐列表出现「ZIP 加密自动爆破」，点它跳 `#/op/zip-auto-crack` 自动开跑，结果区出 `★ 命中口令：804127` 与可下载 `payload.txt`；193 个操作页逐页渲染 0 报错
- 7zz WASM 单实例连续 `callMain` 约 450 次后堆损坏（`memory access out of bounds`，表现为后面的正确口令也测不出）；`a7z-brute` 改为每 300 个候选一批、每批重建 worker，7500 候选掩码命中第 7392 个实测正常
- ZIP：识别 2 条伪加密（中央目录置位、本地头未置位）；伪加密修复覆盖 4 种变体（双置位 / 仅中央目录 / 仅本地头 / 数据前 12 字节假加密头），修后 Python zipfile 与 `7za t` 均通过；真 ZipCrypto 与 ZIP-AES 自动保留不误修
- WAV：结构解析 + 音频 LSB 取到 `flag{audio_lsb}`（尾部 0x00 自动折叠提示）
- pcap：HTTP 记录 2 条、导出对象 1 个、动态脚本告警
- docx：4 部件拆包 + 正文 `flag{docx_hidden}`
- NBT：`{ flag: "flag{nbt_ok}" }`
- 环境面板：本地模式识别（`/api/env` 读到 Python 3.13.14 / Node v22.23.4 / FFmpeg 9.0.2）、7-Zip 通过面板「连接」挂上 `7z.exe` 后显示 `7-Zip 24.09 (x64)` 与真实路径；错误路径给「路径里找不到可执行文件（目录下需有 7z.exe …）」、自动检测给「已找到：7-Zip 24.09 (x64)」；连接后弹窗关闭而面板保持打开、工具行即时刷新；分组调色板切换与恢复默认、昼夜三态与刷新后持久化、减弱动效开关、重置二次确认弹窗、点击外部与 `Esc` 关闭；无接口服务下正确降级为「服务端模式」提示。
- 本机 7-Zip 解包：`plain.7z`（未加密）解出 3 文件 + 1 目录，预览到 `flag{native_7z_ok}`，导出 3 个文件；`enc.7z`（`-mhe=on` 连文件名加密）错口令提示「口令不正确：包已加密（连文件名都加密了）」，填 `123` 后解出并标注 `[加密] LZMA2:12 7zAES:19`；加密 ZIP 同样可解。

拖拽与离线（Chrome，1360×1000 / 1280×900，0 console 错误）：

| 场景 | 结果 |
| --- | --- |
| 拖拽悬停 | 出现全屏提示层，文案按当前页面变化；松手后不跳离页面 |
| 文本操作页 ← `.txt` | 内容直接填入输入框，下方回执条显示「文件名 · 类型 · 大小 · 编码 · 密文特征」 |
| 文本操作页 ← `.png` | 弹识别浮层，列出 PNG 块解析 / LSB / 位平面 / APNG 四项推荐；点第一项跳到 `png-chunks` 并自动挂上该文件 |
| 文件操作页整页 ← `.zip` | 拖到页面任意位置（不必精确对准小投放区）即载入投放区 |
| 文件操作页 ← 类型不匹配 | 载入后追加建议条「识别为 PNG 图像，当前操作未必最合适 → 转到 PNG 块解析 / 留在本页」 |
| 首页 ← `.txt` | 直接填入一键求解框，并给「直接求解」按钮与密文类型标签 |
| 分类页 ← `.png` | 弹浮层说明识别结果，停留在当前页不跳走 |
| 双图操作 | 第一格已满时新文件自动进第二格 |
| 投放区松手后遮罩残留（已修） | 投放区的 `drop` 会 `stopPropagation`，旧的冒泡阶段监听收不到事件，遮罩有概率永久停留；现改为捕获阶段无条件清除 + `dragover` 心跳看门狗（1s 无心跳自动收摊），17 项遮蔽回归全过 |
| 真实文件闭环 | `hidden.png` → `png-chunks` 取出 tEXt `flag{png_text_chunk_hidden}`；`sample.zip` → `zip-structure` 列出 2 条目；`tone.wav` → `wav-info` 结构 + `audio-lsb` 还原 `flag{wav_lsb_ok}` |
| 脚本库全内置 · 12 个新操作 | Node 实测：套娃 ZIP 3 层 clue 自动读钥匙解出 `flag{matryoshka_ok}`；嵌套 ZIP 递归解出 `flag{nest_ok}`；同质 txt 归档分析提取首字节/字节列；Base64→ZIP 一步解出 `flag{b64_zip_ok}`；hex→PY/PYC 识别与内联字符串；0x25/0x2D zlib 与全流扫描解出 `flag{zlib_hidden_ok}`；时间戳 ASCII 解出 `flag{imgtime_ok}`；鼠标脚本输出 200×200 合法 PNG；.eml 研判命中 SPF/DKIM/DMARC fail、Reply-To/Return-Path 伪造、危险双扩展名附件与 `flag{phish_mail_ok}`；Web/auth 日志溯源给出嫌疑 IP 排名与时间线；`pcap-autoflag` 命中 `flag{test_intel_flag}`；全部 39 条脚本 native=true、manual=0，总操作 193 |
| AI 解题助手 · 端到端 | 模拟 OpenAI 兼容接口（流式 SSE + `reasoning_content` + CORS）+ 无头 Chrome CDP **24 项全过**：未配置提示、保存配置 / 检测连接（本机代理 4 ms）、流式增量渲染、flag 高亮、代码块与复制按钮、思考过程折叠、停止生成保留片段并标注「已停止生成」、重新生成替换而非追加、清空对话同步清 localStorage；自动分诊「RSA / 共模」命中 Crypto（system 40344 字，含 ctf-crypto 全文）、「Base64」上下文命中 Misc、无关键词不注入技能（system 1991 字）；「AI 解读」上下文带操作名 / 输入 / 输出且回复引用 `flag{op_ctx_test}`；文件操作页入口与上下文正常；关闭代理后浏览器直连可用；纯静态 `python -m http.server`（POST 返回 501）下自动回退直连成功；**console 错误 0** |
| AI 设置 · 供应商切换 | 无头 Chrome CDP **21/21 通过**：旧配置（无 `providers`）首次加载自动迁移为 1 个 DeepSeek 供应商并保留旧 Key、立即落盘，侧栏显示「供应商」行；模型标签改为卡片列表（无旧表单字段，温度收进高级设置折叠）；「＋ 添加供应商」预填默认地址、点预设填充硅基流动、非本机未填 Key 拒绝保存并提示；保存并启用后未点全局保存即写入 `providers`（2 个）且 `activeProviderId` 指向新供应商、顶层 `baseUrl/apiKey/model` 同步、状态栏即时更新；点「取消」并刷新后仍为 Silicon 使用中；点 DeepSeek 卡片一键切回且原 Key 保留、卡片高亮、提示「已切换到供应商」；编辑回填并更新模型后设为使用中；删除使用中的供应商自动回落到剩余供应商；全局「保存」写入温度 0.7 并保留供应商；发消息请求使用当前供应商的接口与模型（mock 记录 `prov-model-A`）；console 0 错误 |\n| AI 设置 · Skills / MCP | 双后端 `POST /api/mcp/tools` 与 `/api/mcp/call` 实测（Node 与 Python 各 10 项，20/21 通过；唯一失败为模拟服务器计数器递增的断言，非功能问题）：模拟 stdio MCP 服务器 `tools/list` 返回 `echo` / `add` 及 inputSchema、`tools/call` 回显 `ECHO:你好`、`SUM=42`、未知工具 `isError:true`；模拟 Streamable HTTP 服务器 `ping` 返回 `PONG:hi #n`（JSON 响应与会话头）；不可达 URL / 不存在的命令 / 非法地址均返回中文错误。无头 Chrome CDP + 模拟模型 **29/29 通过**：AI 设置三标签、切标签隐藏「检测连接」、新建自定义技能（启用 + 自动注入）、导入 `SKILL.md` 解析 frontmatter、删除；MCP 表单切 stdio、测试连接并获取 2 个工具、保存列表、列表「检测 / 获取工具」；保存后 `customSkills` / `mcpServers` 落盘、技能下拉出现「自定义 · …」、侧栏显示「1 个已启用 · 2 个工具」；刷新后发消息：首轮系统提示含「已加载自定义技能」正文标记与「MCP 工具」章节（`echo（message*:string）`、`server id: mcp-…`），模型输出 `[[CALL: {"tool":"mcp",…}]]` 后真实调用返回 `ECHO:测试` 并渲染成功调用卡片，第二轮带调用结果续答输出 `FINAL: 已收到 ECHO:测试`；选中自定义技能时正文只注入一次；技能库列出 12 个技能（11 内置 + 1 自定义）并可从编辑入口打开设置定位技能；console 0 错误 |
| AI 代理接口 | `serve.mjs` / `Start.py` 的 `POST /api/ai/chat`：curl 实测 SSE 原样流式透传（`X-Eb-Ai-Proxy`、`Transfer-Encoding: chunked` / `Connection: close`）、Authorization 与模型名正确透传、`ftp://` 返回 400、上游拒绝连接返回 502 JSON；Python 版 `py_compile` 通过；Node 版限制 8 MB 请求体 |
| AI 解题助手 · ctf-skills 技能库 | 数据：从 `ctf-skills-main` 生成 `data/ctfskills.js`（218 KB，11 技能 SKILL.md 全文 17.5 万字 + 105 份文档目录）与 `data/ctfrefs.js`（2.18 MB，105 份文档 222 万字），Node 校验 11 技能 / 105 文档与目录一致。无头 Chrome CDP + 模拟模型实测 **20/20 通过**：首屏只加载 `ctfskills.js` 不加载 `ctfrefs.js`；模型设置「检测连接」经 `/api/ai/chat` 返回 `连接正常 · 5–22 ms · pong`；技能库弹窗 11 个技能、ctf-crypto 16 份文档 + 38281 字预览；勾选 `rsa-attacks.md` 后侧栏「已附 1 份 · 约 1.9 万字」、发消息后才动态加载 `ctfrefs.js`；自动分诊「Web 题 / SQL 注入」首轮系统提示含 solve-challenge + ctf-web + 手动附加的 RSA 文档（39270 字）、回复 `[[LOAD: ctf-web/sql-injection.md]]` 被自动清理并续答，第二轮系统提示 77985 字（含 sql-injection 全文）并输出 `flag{skill_doc_loaded_ok}`，消息徽标「Web · 参考 2 份」；下一轮 `flag{manual_doc_ok}` 证明附加文档持续生效；未知路径 `ctf-web/field-notes.md` 被清理并提示未找到、不触发续答；侧栏自动切到 ctf-web 19 份文档；`ebmisc.ai.refs.v1` 持久化两份文档；console 报错 0 |
| AI 解题助手 · 历史会话保存 | 本地模拟 OpenAI 兼容接口（SSE + 延迟 700ms + `reasoning_content`）+ 无头 Chrome CDP **15/15 通过**、console 错误 0：空态卡片 / 提示 /「＋ 新对话」正常；发送首条提问后生成期间用户消息已落盘（1 会话 1 条）、流式期间点「新对话」被拦截；回复完成写入 2 条（含思考过程），标题取首条提问、元信息「10:56 · 1 问 · 2 条」、`#aiSessCount`「1 个」；「新对话」回欢迎页不清历史；第二会话独立且最新在前；刷新后恢复上次激活会话与思考折叠、无重复；点击旧会话切换消息区 / 高亮 / `activeId`；追问后当前会话变 4 条（2 问）并自动置顶、另一会话不变；删除非当前会话不影响当前；再刷新仍保留 4 条（2 用户 + 2 助手）；暗 / 亮主题截图正常；指挥板时间线第 4 步随会话历史标记「DONE · 已审计」；「清空对话」删除当前会话并落盘 `sessions=[]`；旧版 `ebmisc.ai.chat.v1` 首开自动迁移并清理旧键；预置 35 个会话只保留 30 个且指定 `activeId` 正常恢复；存储 `ebmisc.ai.sessions.v1` 结构 `{v,activeId,sessions}` |
| AI 解题助手 · 调用本地工作台 | 本地模拟 OpenAI 兼容接口（按场景返回 `[[CALL: ...]]`、SSE 160ms）+ 无头 Chrome CDP **30/30 通过**、console 错误 0：侧栏「本地工作台工具」5 个工具与「85 文本 · 108 文件 = 193」；SINGLE 一次回复 2 条调用（`run base64 · decode` 解出 `flag{tool_call_ok}`、`search "morse"` 命中操作 + 套路）自动续答，回复只留调用卡片、不展示指令原文，会话持久化 `calls`；第 2 次请求角色 `system,user,assistant,user`、含「【本地工作台调用结果】」；系统提示 38290 字含工具章节与操作目录；`auto` 一键求解命中 `flag{auto_tool_ok}`；失败路径（未知 id 给相近操作、`zip-structure` 文件类不可代调、`open #/evil` 非法路由）3 张错误卡 0 成功并回传修正；`evidence` 读到本机证据链种子 `flag{seed_ev_ok}`；JSON 写坏生成「调用指令格式无效」错误卡并续答；多轮上限初始 + 4 轮续答 = 5 条助手消息、toolMsgs 0,1,2,3,4 后停止；刷新恢复 6 个会话与 5 张调用卡并切回 SINGLE 正常；`open #/op/base64` 跳转后仍续答落盘、返回 AI 页可见卡片；非法 dir 报错并给可用方向、非法 select 参数忽略后默认解码出 `x`；暗色 ir / 亮色 analyst 截图正常。同时修复刷新后证据链未从 `localStorage` 恢复（常量前置，避免 `state` 初始化时 TDZ 被 catch 吞掉） |
| 本地工具检查 · 独立页面 #/localtools | 早期内嵌面板验证如上（探测 13/16、set/reset、下载网址 17/17）。改为独立页后复验：顶栏导航 8 项，`本地工具检查` 紧随 `工具索引` 之后，点击路由 `#/localtools` 高亮且状态栏显示 `/ 本地工具检查`；工具索引页不再含内嵌面板（`.tools-layout`/`#ltPanel` 不存在），44 行目录与 36 个下载链接、8 个随盘提示保持正常；独立页双列卡片 16 张（当前 14 已连接 / 2 未检测，010 Editor 为用户手动连接）、概览 `14 / 16 已连接`、`serve.mjs · win32`、过滤未检测 2 张、Wireshark 展开 7 个核心替代 op 与官网链接、010 Editor 跳转 `#/op/hex-patch`、重新检测 toast 正常；≤820px 单列、无横向溢出；版本 `v1.2.5` 三处同步、弹窗 26 条首条 `1.2.4`；四套风格与暗/亮截图正常；CDP 全部通过、console 0 错误；字号放大复验：卡片标题 15px、展开正文 13.5px（行高 1.72）、角色 13.8px、官网链 12.5px、路径 12px、快捷说明 13.2px、核心替代按钮 12.8px（高 31px）、进阶 13px、页头标题 20px，双列与 ≤820px 单列布局不变，console 0 错误；补齐缺失工具复验：HxD 2.5 便携部署 `隐写与其他/HxD`（`portable` 路径已登记）、DeepSound 2.1 官方 MSI 解包部署 `隐写与其他/DeepSound 2.0`、010 Editor 17.0.3 解包到 `D:/Reverse/010 Editor installer/010 Editor` 且手动连接指向真实 exe，探测 16/16 已连接；版本 v1.2.5、弹窗 26 条首条 1.2.5 |
| 流量情报速览 · `pcap-intel` | Node 实测：合成 59 包 pcap（HTTP 登录/爆破/上传 WebShell/命令回显/sqlmap/dirsearch/FTP/Telnet/Basic Auth）15 ms 出报告，识别网址含义 18 个、文件路径 20 处、工具 5 个、口令 6 组（HTTP Basic / FTP / Telnet / 表单）、命令 2 条、flag 1 个；`one-traffic` 链首步已接入；`pcap-autopilot` 流量一把梭输出首段已并入同一份情报速览（max=8）并计入打分 |
| 全站操作页 | 193 个页面逐页渲染 0 报错；一键解题中枢 + 12 个一键入口单独复验，标题、参数控件、首页计数（193）、侧栏徽标（12）均正确 |
| ZIP 错位重建 | 拿 [SWPU2019]「你有没有好好看网课」原包（外层 7 个本地头、CD 的 local_offset 被内层污染）实测：扫出 7 头 / 识别 4 个嵌套 / 输出 3 条顶层，导出的 fixed.zip 能被标准解压器直接打开 |
| ZipCrypto 掩码爆破 | 同一题对 `flag3.zip` 跑 6 位纯数字，**501 ms** 命中 `183792`（第 183793 个候选），解出 20713 字节 docx 且 CRC 校验通过；`show` 出「敲击码 + Base64」提示正文 |
| JPEG 尾部 | `jpeg-info` 改为「跳过 00/0A/0D/FF 填充 + 抽可打印串」，在 606 字节填充里直接列出 `swpuctf{A2e_Y0u_Ok?}` |
| 外部请求审计 | 遍历全站（首页 / 26 分类 / 193 操作 / 手册 / 工具索引 / 脚本库）累计本地请求全部落在 127.0.0.1，**外部请求 0**、外部主机 0 |
| 与佛论禅 · 双向互操作 | 用上游 `yufolunchan-offline/core.js` 生成的 V1「佛曰」与 V2「如是我闻」密文全部还原；本工具生成的密文上游也能解；V2 的 LZMA1 用 Python `lzma` 真实压缩流单独验证解压正确 |
| AES 实现 | FIPS-197 三组官方向量（128/192/256）ECB 解密全部命中；CBC 往返一致 |
| 音频摩斯 | 自造 800Hz/8kHz 的 `FLAG` 摩斯 WAV，自动测出点 100ms / 划 300ms / 12 WPM，还原出 `FLAG` |
| WebShell 解密 | 自造哥斯拉 pcap（马源码 `xc="0123456789abcdef"` + 加密 POST/回包），自动抠到密钥并解出 `cmdLine` 与 `flag{godzilla_pcap_ok}` |
| 脚本库页 | 39 条脚本全部列出，搜索、分组、复制命令、跳转等价操作均正常；39 项全部标注「已内置」（需本地运行 0 项） |
| 断网复核 | 用路由拦截阻断一切非 127.0.0.1 请求后，首页与操作页仍正常渲染，0 错误 |
| 零宽字符 · 330k 兼容 | 用原站 `unicode_steganography.js` 生成的文本/二进制/纯零宽三类密文全部还原；反向生成的密文原站也能解，双向互操作 PASS |
| 一键解题 · 数据层 | Node 单测全过：193 个操作 / 12 个一键入口 / 无重复 id；合成 PNG 的 tEXt 解出 `flag{png_tEXt_chunk}`、合成 pcap 解出 `flag{pcap_one_step_works}` 且导出 HTTP 正文为附件、合成 nginx 日志定位到攻击 IP `9.9.9.9`、Base64 与零宽两种密文各解出 `flag{text_one_step_ok}`、空输入给提示不报错、未知二进制仍出报告 |
| 一键解题 · 浏览器实测 | CDP 驱动真实无头 Chrome（非虚拟时钟）：图片链 11 步 **194 ms 全完成 0 失败**（LSB 抽出 1536 字节、位平面与三组通道运算各出图、barcode 1000 ms 判「未识别到码」、steghide 8 口令 72 ms 走完）；中枢页 10 张方向卡 + 拖入 PNG 自动跳 `#/op/one-image` 并自动开跑；操作页拖入日志自动执行 9 步；两处 **console 错误 0** |
| 一键解题 · 误判修复 | 以太网 pcap 曾被 USB HID 键盘当成按键（把 IP 头按 8 字节模板碰运气），现仅 249/220 链路才解析，普通 pcap 明确提示「以太网 pcap 里没有 HID 报告」 |
| 一键解题 · 超时保护 | 单步 15 s 上限：某一步卡住（大图逐像素、WASM 未就绪）标记「超时」并继续下一步，不拖死整条链 |
| 零宽字符 · 自动探测 | 330k 默认、ZWSP4、2 字符集、自定义顺序（全排列兜底）四类字符集均正确识别；普通文本不误报；18 项算法用例 + 10 项 UI 端到端用例全过 |
| Node 备用服务 | `node serve.mjs` 正常应答；`.wasm` 下发 `application/wasm`；`/api/health` 200；目录穿越返回 404 |
| file:// 直接打开 | 显示「需要用本地服务打开」说明卡，给出 `Start-Windows.bat` / `py Start.py` / `node serve.mjs` 三条路径，而非空白页 |
| 离线自检面板 | 5 项本地资源全部「本地就绪」，结论「全部 4 项本地资源就位，断网可完整运行」 |
| ZigZag 重排 | 8×8 / 6×4 / 1×5 / 5×1 / 21×21 五种尺寸：索引序列均为完整排列，打散→还原严格互逆（10 项断言） |
| SVG 扫描 + 零宽 5 字符集 | 21 项单测全过：注释密码 / metadata / 隐藏 text / data URI 头字节 / 超长 path 均命中；nsw5、nsw5b、t3、t3b 四种字符集往返一致，且不指定字符集时自动探测也能选中 nsw5 |
| 流量取证（合成 pcap） | 手工构造 36 包 pcap（HTTP/PNG、FTP、TLS ClientHello、6 条 DNS、ICMP 明文、25 端口 SYN 扫描）：主机画像正确断出「服务端(HTTP/FTP/HTTPS)」与「扫描源」，TLS 取到 SNI `flag.example.com`，HTTP 正文按字节导出 16 字节 PNG 且首字节 `89 50 4E 47` 未损坏，FTP 取到 `admin / s3cret`，扫描识别命中 `10.9.9.9` |
| 流量取证（USB） | 自造 USBPcap 帧（链路 249，27 字节头 + 4 字节 HID 报告）：鼠标轨迹输出 SVG；以太网 pcap 喂给鼠标操作时明确提示「不是 USBPcap」而不是误判 |
| 日志分析 | 8 行 nginx 日志（含 sqlmap UA、union select、cmd=whoami、dirsearch 404、两次 upload、csrf 外传）：攻击链自动聚焦 `9.9.9.9`，阶段分为 侦察 1 / 利用 1 / 落地 3；SSH 认证日志 6 次失败后成功 → 正确判定「爆破成功嫌疑」 |
| 内存镜像（512 MB 真镜像实测） | Windows XP 512 MiB 物理内存 dump：格式识别判 `raw`；字符串快筛在 1.4 s 内把 `-----BEGIN OPENSSH PRIVATE KEY-----` 置顶；按偏移取出的 2646 B PEM 经 `ssh-keygen` 验签成功 → RSA-3072 `SHA256:A2KfehmpDjmigUdgE8McVtxp1lzRWtx3ShR7aXVX6b0`；雕刻从 4 处魔数命中里只留下 1 个真 GIF（1047 B / 11 帧），丢弃 206 MiB 假 PNG |
| 内置 7-Zip 引擎（浏览器实测） | CDP 真实无头 Chrome：RAR5 明文 45 ms 解出 `flag{wasm_7z_ok}`；7z 固实 + 头部加密（口令 `123`）35 ms 解出且 40 KB 二进制字节级一致；ZIP AES-256（`-mem=AES256`）5 ms 解出；清单页正确报出 `Type=Rar5`、`Method=v6:128K:m0`、`Physical Size=40238`；**console 错误 0** |
| 内置 7-Zip 引擎（口令链路） | 字典爆破 4 条候选：`t` 模式 3 次尝试 47 ms 命中 `123` 并自动解包出内容；错误口令被判 `code=2` 且不把 0 字节占位当成果；头部加密包（`-mhe=on`）被识别为「归档头部已加密，必须先给口令」而不是笼统的「退出码 -1」 |
| 一键链 · 压缩包（加密 7z） | 拖入 `-mhe=on` 固实包：7 步**全完成**，第 2 步清单报「头部已加密」，第 3 步解包报口令错，第 4 步内置引擎字典爆破命中并解出 `flag{wasm_7z_ok}`，全程 84 ms |
| 一键链 · 压缩包（RAR） | 拖入 RAR5：中枢自动跳 `#/op/one-archive` 并开跑，7 步 6 完成（爆破按条件跳过），第 3 步内置 7-Zip 解包直接命中 flag |
| 便携 Python | 用 `tools/python/python.exe Start.py 8301` 启动：`/api/env` 返回 `3.12.10`、`sevenzip` 探测命中 `tools\7zip\7z.exe` 并标记 `bundled=true`；对方电脑未装 Python 也能起服务 |
| `Start-Windows.bat` 优先级 | 存在 `tools\python\python.exe` 时直接用它；删掉后依次回落 `py` → `python` → `node serve.mjs`，最后才提示安装 |
| 编码移植（真值比对） | 社核：上游 V8 生成的密文能直接解出 `flag{test}`；八卦：上游 `☱☴☶☱☵☴☱☴☱☱☴☷` → `flag`；盲文：`⠋⠇⠁⠛` → `flag`；Base45：`flag{test}` → `U.C5ECERF6$CVWE`（与上游逐字符一致） |
| 编码互逆 | 社核 / 八卦 / 盲文 / Base45 / Z85（含规范向量字节→`HelloWorld`）/ BWT（5 组含中文与空串）/ NATO / 金甲虫 / ROT 全家族 往返一致，共 49 项断言全过 |
| 界面改版 · 应急响应台证据链 | 无头 Chrome CDP 端到端 **24/24 通过**、console 报错 0：首页四步时间线 / 判定卡 / 样本投递 / 证据链渲染正常；顶栏 7 项导航与图标轨 7 项正确高亮；状态栏 `OPS 193 / SCRIPTS 39/39 / KB 32 / ● READY`；暗色底 `rgb(15,17,19)`；`Base64(flag{ir_case_file_evidence_ok})` → 一键求解判定卡显示 flag（来源 `one-auto`、耗时 12–19 ms、源输出已校验），证据链写入 1 条并持久化到 `ebmisc.evidence.v1`、刷新后恢复，状态栏 `FLAG ×1`；操作台 `#/op/base64` 工单头 `OP-8087 / CAT Base 系列 / STATUS RUNNING→FLAG`，输出判定条 + 动作条（AI 审计 / 复制输出 / 回填输入 / 记入证据链）正常并自动记入第 2 条；操作库 `#/ops` 渲染 193 行、24 个分类 chip、搜索 `zip` 过滤 34 行；`#/onestep`、`#/scripts`、`#/kb`、`#/tools`、`#/ai` 路由渲染与顶栏高亮正常；亮色主题 `rgb(238,241,244)` 下首页保留 2 条证据仍判出 flag，操作台正常；环境面板从图标轨底部可打开（高 923px、位于视口内）；操作总数 193 / 脚本 39/39 / 套路 32 不变 |
| 界面风格模板 · 环境切换 4 套 | 无头 Chrome CDP **16/16 通过**、全路由冒烟 4 风格 × 7 路由（home / ops / onestep / ai / scripts / kb / tools）0 失败、console 报错 0：环境面板「外观 · 界面风格」渲染 4 张风格卡（ir/soc/kali/analyst）且默认选中 `ir`；逐套点击后 `data-style` / `data-theme` / `body` 底色 / `--primary` / `ebmisc.style` 持久化均正确（`soc` 暗 `rgb(8,17,26)` 主色 `#29d3e6`；`kali` 暗 `rgb(11,10,18)` 主色 `#c792ea`；`analyst` 亮 `rgb(238,240,243)` 主色 `#f97316`；`ir` 暗 `rgb(15,17,19)` 主色 `#ff4d4f`）；刷新后保留 `analyst` 亮色且首屏无回退；三套新风格下操作台执行 `Base64` 解码正常（输出 `flag{style_test_ok_1234567890}`、判定条、STATUS DONE）、操作库 193 行；「主题配色」可叠加在风格之上（`ebmisc-accent-vars` 生效），再切换风格会清除换肤并恢复签名主色；主页 / 操作台 / 操作库 / AI / 脚本 / 手册 / 工具 / 一键解题截图核对暗/亮变体无溢出 |
| 外观保存 · 跨端口恢复 | 双后端 `GET/POST /api/prefs` 实测（Node 与 Python 各 8 项，16/17 通过；唯一失败为测试脚本未在两个后端之间清文件，非功能问题）：空配置读取、四字段保存、部分字段合并、清空 accent、非法值拒绝并给中文错误、motion 布尔归一、落盘 `ui.conf.json`。无头 Chrome CDP **19/19 通过**、console 0 错误：环境面板出现「外观 · 保存」区与「立即保存外观」按钮；点 `03 专业工具三窗格` 自动写 `style:"analyst"`，状态变绿显示「已保存到本机 ui.conf.json（15:30:47）· 重开工作台自动恢复」；切亮色、选「常青」、开「减弱动效」依次写入 `theme/accent/motion`；**换端口（8296，localStorage 为空的新 origin）**打开后自动恢复 analyst 风格、亮色主题、常青配色覆盖层与 `reduce-motion`，并同步回 localStorage；面板选中态与保存一致；点「立即保存外观」toast「外观设置已保存到本机」且文件不变；切回默认风格与「恢复默认」配色后文件同步为 `style:"ir", accent:""` |
| 外观保存 · 每次打开先读回（v1.3.0） | 无头 Chrome CDP **17/17 通过**、console 0 错误：预设服务端 `ui.conf.json` 为 `analyst / light / #c8a45c / 减弱动效`，全新浏览器（localStorage 为空）打开并用 CDP 把 `/api/prefs` 人为延迟 700 ms——DOM 就绪时页面仍带 `is-preboot`（body `visibility:hidden`，外观暂为默认），**首次渲染发生在 883 ms（晚于 700 ms 延迟）且此刻已是 analyst + light + 曜金配色层 + reduce-motion**，显示时 body 可见且无默认模板闪屏；localStorage 同步为同样四项，面板同步状态 `saved` 且带 `savedAt`；二次打开保持 analyst + light；阻断 `/api/prefs`（`Network.setBlockedURLs`）并清空 localStorage 后仍 217 ms 内正常渲染首页并退回 `ir/dark`，状态标记 `local`，2.6 s 兜底未触发。Node 与 Python 后端 `GET /api/prefs` 均返回顶层 `savedAt` |
| 版本规则与更新记录 | 按「一次优化 +0.0.1、满 10 次进位」自 v1.0.0 基线累计 30 次更新 → **v1.3.0**；左侧图标轨「环境」上方版本按钮（显示 `v1.3.0`）打开弹窗：当前版本、计数规则与 31 条倒序记录（`v1.3.0` 当前 → `v1.0.0` 基线）；曾以无头 Chrome CDP 10/10 复验弹窗交互（按钮位于环境上方、条目顺序与数量、规则文案、×/Esc/遮罩关闭、列表滚动到底、暗/亮双主题与 analyst 风格），console 0 错误 |

---

## 十、第三方组件与许可

项目主体采用 MIT 许可（全文见 `LICENSE`）。随包分发的第三方组件各自遵循原许可，不按 MIT 再授权：

| 路径 | 组件 | 许可 |
| --- | --- | --- |
| `public/wasm/steghide/` | steghide 0.5.1（WASM 构建） | GPL-2.0，全文见 `COPYING.txt` |
| `public/wasm/zxing/` | zxing-wasm（二维码） | MIT，全文见 `LICENSE` |
| `tools/7zip/` | 7-Zip 命令行与动态库 | LGPL-2.1（含 unRAR 限制），全文见 `License.txt` |
| `public/wasm/7z/` | 7-Zip 26.00 的 7zz WASM 构建 | LGPL-2.1 + unRAR 限制，见 `License.txt` / `unRarLicense.txt` |
| `tools/python/` | Python 3.12.10 embeddable | PSF License，见 `LICENSE.txt` |

由于分发物内含 GPL-2.0 组件，整体再分发时应按 GPL-2.0 兼容方式处理；若只取 `src/` 与 `data/` 二次开发，可按 MIT 使用。

---

## 十一、声明

仅用于 CTF 竞赛、自有样本与已获授权的安全测试。所有解析在本机完成，工具不收集、不上传任何输入内容。

**作者：圆肖**
