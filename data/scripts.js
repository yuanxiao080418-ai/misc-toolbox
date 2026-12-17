/*
 * scripts.js — 桌面「脚本」目录里 Misc 相关脚本的索引。
 *
 * 数据来源：C:\Users\圆肖\Desktop\脚本\Misc（隐写与其他 32 个 + 流量与取证 7 个）。
 * 字段：
 *   id      稳定标识
 *   name    脚本名（去扩展名）
 *   path    相对目录
 *   group   分组：stego / file / traffic / img / audio / helper
 *   desc    这个脚本到底解决什么
 *   usage   命令行（可一键复制）
 *   key     参数 / 使用要点
 *   op      本工具里能力对等的操作 id（39 项全部已内置为浏览器原生操作）
 *   native  该能力是否已经被内置成浏览器原生操作
 */
export const SCRIPT_ROOT = "C:\\Users\\圆肖\\Desktop\\脚本\\Misc";

export const SCRIPT_GROUPS = [
  { id: "all", name: "全部" },
  { id: "stego", name: "隐写 / 编码" },
  { id: "file", name: "文件 / 压缩" },
  { id: "traffic", name: "流量 / 取证" },
  { id: "img", name: "图片 / 二维码" },
  { id: "audio", name: "音频" },
  { id: "helper", name: "体检 / 调度" },
];

export const SCRIPTS = [
  /* ---------------- 隐写 / 编码 ---------------- */
  {
    id: "buddha", name: "与佛论禅解密", path: "隐写与其他\\与佛论禅解密.py", group: "stego",
    desc: "把「佛曰：」「如是我闻：」密文还原。原脚本只有 50 字的残缺映射表（把佛字直接对 a-z），属于早期误判，真实算法是 AES-256-CBC + 佛字表。",
    usage: "python 与佛论禅解密.py", key: "旧脚本映射表不全，只能对上个别字符；要真解请用本工具「与佛论禅 / 佛曰」操作。",
    op: "buddha", native: true,
  },
  {
    id: "mojibake", name: "乱码文本还原", path: "隐写与其他\\乱码文本还原.py", group: "stego",
    desc: "UTF-8 被当 Latin-1 读出来的乱码（Ã¤Â½â€º）反推回原文。",
    usage: "python 乱码文本还原.py", key: "原文写死在脚本里；本工具支持 6 条路径自动打分，包括 GBK/Big5 反查。",
    op: "mojibake-fix", native: true,
  },
  {
    id: "zw", name: "零宽字符解码", path: "隐写与其他\\零宽字符解码.py", group: "stego",
    desc: "提取 U+200B/200C/200D 隐藏的比特流。",
    usage: "python 零宽字符解码.py", key: "只支持 2 进制映射；真正的「佛曰版」零宽是 4 进制 4 字符集，本工具两种都覆盖。",
    op: "zero-width", native: true,
  },
  {
    id: "base64stego", name: "Base64隐写提取", path: "隐写与其他\\Base64隐写提取.py", group: "stego",
    desc: "利用每行 Base64 结尾 '=' 填充位藏比特，逐行取末位还原隐藏串。",
    usage: "python Base64隐写提取.py", key: "只认标准字母表 + '=' 结尾；行内不能有其它字符。",
    op: "base64-stego", native: true,
  },
  {
    id: "base64hide", name: "Base64隐藏文件提取", path: "隐写与其他\\Base64隐藏文件提取.py", group: "stego",
    desc: "同上，但从文件读入、把还原结果落盘。",
    usage: "python Base64隐藏文件提取.py 密文.txt", key: "参数是硬编码文件名，先改路径再跑。",
    op: "base64-stego", native: true,
  },
  {
    id: "base64rar", name: "Base64解码保存为RAR", path: "隐写与其他\\Base64解码保存为RAR.py", group: "file",
    desc: "题目给一大段 Base64，解出来是 RAR 头（52 61 72 21）。",
    usage: "python Base64解码保存为RAR.py", key: "一步完成 Base64 解码 → 识别 RAR/ZIP/7z → 列条目与解出内容。",
    op: "b64-archive", native: true,
  },
  {
    id: "base64zip", name: "Base64解码转ZIP", path: "隐写与其他\\Base64解码转ZIP.py", group: "file",
    desc: "Base64 → ZIP → 直接列条目读 flag.txt。",
    usage: "python Base64解码转ZIP.py", key: "一步完成 Base64 解码 → 识别容器 → 列条目 / 预览文本 / 抽 flag。",
    op: "b64-archive", native: true,
  },
  {
    id: "hexzip", name: "十六进制转压缩包", path: "隐写与其他\\十六进制转压缩包.py", group: "file",
    desc: "十六进制串（常以 789c 开头 = zlib）还原成 zip。",
    usage: "python 十六进制转压缩包.py", key: "789c 开头是 zlib 不是 zip，先解压再认格式；本工具「裸流解压」会自动认。",
    op: "zlib-unpack", native: true,
  },
  {
    id: "hexpy", name: "十六进制转PY文件", path: "隐写与其他\\十六进制转PY文件.py", group: "file",
    desc: "把一段 hex 还原成可执行 .py（有时是 pyc / 脚本）。",
    usage: "python 十六进制转PY文件.py", key: "还原后先看头 4 字节：pyc 是 magic，py 是文本。",
    op: "hex-to-file", native: true,
  },
  {
    id: "hexstr", name: "十六进制字符串解码", path: "隐写与其他\\十六进制字符串解码.py", group: "stego",
    desc: "0x 开头的 hex 串转 UTF-8 文本。",
    usage: "python 十六进制字符串解码.py", key: "本工具「十六进制」操作支持带 0x 前缀、空格分隔、奇数长度补零。",
    op: "base16", native: true,
  },
  {
    id: "octal", name: "八进制解码", path: "隐写与其他\\八进制解码.py", group: "stego",
    desc: "清掉八进制串里的杂字符后还原字节。",
    usage: "python 八进制解码.py in.txt out.bin", key: "三位一组；含非法字符时脚本会先过滤。",
    op: "radix-convert", native: true,
  },
  {
    id: "ook", name: "Ook转Brainfuck", path: "隐写与其他\\Ook转Brainfuck.py", group: "stego",
    desc: "Ook!/Ook. 语法转 Brainfuck 并直接解释执行，输出即明文。",
    usage: "python Ook转Brainfuck.py", key: "注意 Ook. Ook? 这种「词对」要成对切分，粘错空格会全乱。",
    op: "ook", native: true,
  },
  {
    id: "rgb", name: "RGB矩阵可视化", path: "隐写与其他\\RGB矩阵可视化.py", group: "img",
    desc: "题面给一堆 (r,g,b) 三元组，画成色块图，常直接看出二维码或文字。",
    usage: "python RGB矩阵可视化.py", key: "依赖 matplotlib；矩阵写在代码里，要手动贴。",
    op: "rgb-matrix", native: true,
  },
  {
    id: "ansi", name: "终端录像ANSI渲染", path: "隐写与其他\\终端录像ANSI渲染.py", group: "helper",
    desc: "asciinema / script 录像按 ANSI 指令重放到屏幕，输出最终画面。终端机类题目必备。",
    usage: "python 终端录像ANSI渲染.py 录像.bin --rows 24 --cols 80",
    key: "屏幕尺寸必须与录制时一致，否则光标定位会错行。",
    op: "ansi-screen", native: true,
  },

  /* ---------------- 文件 / 压缩 ---------------- */
  {
    id: "zipfake", name: "Zip伪加密破解", path: "隐写与其他\\Zip伪加密破解.py", group: "file",
    desc: "清掉本地文件头/中央目录的加密标志位（bit0），让密码框凭空消失。",
    usage: "python Zip伪加密破解.py 题目.zip", key: "两处都要清：偏移 6（本地头）与偏移 8（中央目录）。",
    op: "zip-fake-encrypt-fix", native: true,
  },
  {
    id: "zipmatryoshka", name: "套娃zip逐层解压", path: "隐写与其他\\套娃zip逐层解压.py", group: "file",
    desc: "一千层 zip 套娃，每层口令写在同层 clue.txt 里，自动逐层读到最里层。",
    usage: "python 套娃zip逐层解压.py 第一层.zip", key: "支持 ZipCrypto；钥匙自动从同层 clue.txt / README 读，读不到按命名/递减推断。",
    op: "zip-matryoshka", native: true,
  },
  {
    id: "zipnest", name: "嵌套压缩包递归解压", path: "隐写与其他\\嵌套压缩包递归解压.py", group: "file",
    desc: "递归解 zip，支持 WinZip AES（方法 99 / AE-1/AE-2，AES-128/192/256 + PBKDF2），并自动试「密码=文件名」。",
    usage: "python 嵌套压缩包递归解压.py 题目.zip", key: "AES / ZipCrypto / RAR / 7z 均走内置引擎；自动试「密码=文件名」。",
    op: "zip-nest", native: true,
  },
  {
    id: "zlib", name: "zlib解压", path: "隐写与其他\\zlib解压.py", group: "file",
    desc: "从图片/数据里抠出来的裸 zlib 流直接解压。",
    usage: "python zlib解压.py", key: "路径写死；本工具「裸流解压」会在前 64 字节自动找流起点并递归脱壳。",
    op: "zlib-unpack", native: true,
  },
  {
    id: "hidfix", name: "隐藏数据提取修复", path: "隐写与其他\\隐藏数据提取修复.py", group: "file",
    desc: "按固定偏移（0x25 长度、0x29 数据）从文件里抠 zlib 段并解压。",
    usage: "python 隐藏数据提取修复.py 题目.png", key: "固定偏移失败时会自动全文件扫描 zlib/gzip 流并逐个尝试解压。",
    op: "zlib-offset-fix", native: true,
  },
  {
    id: "imgsep", name: "图片分离", path: "隐写与其他\\图片分离.py", group: "img",
    desc: "一图多文件：识别 PNG/JPEG/GIF/BMP/ZIP，切 IEND 之后的附加数据、扫描内嵌文件、处理整字节倒置的图。",
    usage: "python 图片分离.py 题目.png", key: "先跑它看清结构，再决定用 binwalk 还是手工切。",
    op: "carve", native: true,
  },
  {
    id: "imgsplit", name: "图片文件分离", path: "隐写与其他\\图片文件分离.py", group: "img",
    desc: "按固定偏移把一张 jpg 切成两半（前后各一个文件）。",
    usage: "python 图片文件分离.py", key: "偏移硬编码；本工具「文件雕刻」用签名扫描，不用猜偏移。",
    op: "carve", native: true,
  },
  {
    id: "crcfile", name: "文件字符串提取", path: "隐写与其他\\文件字符串提取.py", group: "file",
    desc: "zip 里 data.txt 只剩 CRC 值时的经典爆破：用 CRC32 反查 4 字节原文。",
    usage: "python 文件字符串提取.py", key: "字符集 = 大小写字母+数字+/+=；68 个包逐个爆。",
    op: "crc32-brute", native: true,
  },
  {
    id: "noterar", name: "音符题RAR分析", path: "隐写与其他\\音符题RAR分析.py", group: "file",
    desc: "包里 499 个同名 txt，按哈希/文件名/内容长度逐一分析，判断是比特流还是文件名藏信息。",
    usage: "python 音符题RAR分析.py 题目.rar", key: "RAR/7z 走内置引擎；自动做哈希分组、首字节 ASCII / 比特流、逐位置字节列。",
    op: "archive-notes", native: true,
  },

  /* ---------------- 图片 / 二维码 ---------------- */
  {
    id: "exif", name: "EXIF信息提取", path: "隐写与其他\\EXIF信息提取.py", group: "img",
    desc: "读图片 EXIF 全字段，flag 常藏在 ImageDescription / UserComment。",
    usage: "python EXIF信息提取.py", key: "依赖 Pillow；本工具「JPEG 结构与 EXIF」不需要任何库。",
    op: "jpeg-info", native: true,
  },
  {
    id: "giftime", name: "GIF帧间隔检测", path: "隐写与其他\\GIF帧间隔检测.py", group: "img",
    desc: "打印每帧 duration，帧间隔序列本身就是 0/1 或摩斯（快慢）。",
    usage: "python GIF帧间隔检测.py 题目.gif", key: "间隔差 10ms vs 100ms 常编码二进制；本工具「GIF 元信息」直接列。",
    op: "gif-meta", native: true,
  },
  {
    id: "pngchunk", name: "PNG块结构分析", path: "隐写与其他\\PNG块结构分析.py", group: "img",
    desc: "逐块打印 length/type/CRC，tEXt、zTXt、iTXt 与异常长度一眼可见。",
    usage: "python PNG块结构分析.py 题目.png", key: "IEND 之后的数据不属于 PNG，要另切。",
    op: "png-chunks", native: true,
  },
  {
    id: "qrbatch", name: "批量二维码识别", path: "隐写与其他\\批量二维码识别.py", group: "img",
    desc: "按 000.png ~ 624.png 批量解二维码，拼起来是千字文或 flag。",
    usage: "python 批量二维码识别.py", key: "装有一批编号图片的 ZIP 直接拖入，按自然序逐张解码并拼接。",
    op: "qr-batch", native: true,
  },
  {
    id: "mousetrack", name: "按键精灵脚本", path: "隐写与其他\\按键精灵脚本.py", group: "img",
    desc: "鼠标录制脚本 → 还原成 PNG 点阵图（按坐标画轨迹，能看出字）。",
    usage: "python 按键精灵脚本.py 录制.txt", key: "零依赖自带 PNG 编码；坐标要按屏幕尺寸归一化。",
    op: "mouse-script", native: true,
  },
  {
    id: "imgtime", name: "图片时间戳转ASCII", path: "隐写与其他\\图片时间戳转ASCII.py", group: "img",
    desc: "一批图片的修改时间（mtime）按 ASCII 码拼回字符。",
    usage: "python 图片时间戳转ASCII.py", key: "支持 ZIP（读 UT 扩展时间戳 / DOS 回退）与时间戳文本列表。",
    op: "imgtime-ascii", native: true,
  },

  /* ---------------- 音频 ---------------- */
  {
    id: "mp3morse", name: "MP3摩斯密码提取", path: "隐写与其他\\MP3摩斯密码提取.py", group: "audio",
    desc: "自动检测音调频率、点/划时长与阈值，把 mp3/wav 里的滴滴答答解成摩斯文本。",
    usage: "python MP3摩斯密码提取.py 题目.mp3 --wpm 12",
    key: "反相摩斯加 --invert；噪底高时手动给 --thr。",
    op: "audio-morse", native: true,
  },

  /* ---------------- 流量 / 取证 ---------------- */
  {
    id: "godzilla", name: "哥斯拉流量解密", path: "流量与取证\\哥斯拉流量解密.py", group: "traffic",
    desc: "从 pcap 明文里搜 JSP 马的 xc 密钥，对 POST 体与回包做 AES-ECB 解密再 gunzip，提取 cmdLine 与 flag。",
    usage: "python 哥斯拉流量解密.py 流量.pcap --key 748007e861908c03",
    key: "Java 的 \"AES\" 默认就是 ECB/PKCS5，密钥是 xc 那 16 个 ASCII 字符。",
    op: "webshell-decrypt", native: true,
  },
  {
    id: "antsword", name: "antSword流量解密", path: "流量与取证\\antSword流量解密.py", group: "traffic",
    desc: "蚁剑流量：拿 pass 算 md5 前 16 位作 AES-128 密钥，解 base64 参数看命令与回显。",
    usage: "python antSword流量解密.py 流量.pcap -o 报告.txt",
    key: "自带纯 Python AES 与 pcapng 解析；口令在请求参数里明文可见。",
    op: "webshell-decrypt", native: true,
  },
  {
    id: "webshell", name: "WebShell流量分析", path: "流量与取证\\WebShell流量分析.py", group: "traffic",
    desc: "识别菜刀/蚁剑/冰蝎/哥斯拉四类流量特征，标出每条规则的出处，可选只分析某一类。",
    usage: "python WebShell流量分析.py 流量.pcap --only 哥斯拉 -v",
    key: "先定位是哪种马，再用对应的解密操作。",
    op: "pcap-webshell", native: true,
  },
  {
    id: "usb", name: "USB键盘流量还原", path: "流量与取证\\USB键盘流量还原.py", group: "traffic",
    desc: "usb.capdata 里按 HID 键码还原击键序列。",
    usage: "python USB键盘流量还原.py", key: "8 字节报文里第 3 字节是键码，需处理 Shift 与重复包。",
    op: "pcap-usb", native: true,
  },
  {
    id: "pyshark", name: "pyshark流量解析", path: "流量与取证\\pyshark流量解析.py", group: "traffic",
    desc: "用 pyshark 逐包导出 TCP 负载做 hex→str 粗筛。",
    usage: "python pyshark流量解析.py", key: "依赖 pyshark + tshark；本工具自己解析 pcap，不装任何东西。",
    op: "pcap-stream", native: true,
  },
  {
    id: "trace", name: "取证溯源分析", path: "流量与取证\\取证溯源分析.py", group: "traffic",
    desc: "Web 日志 / auth.log / Windows 事件 / pcap 统一做攻击溯源：时间线、可疑 IP、攻击类型。",
    usage: "python 取证溯源分析.py access.log",
    key: "文本日志与 pcap 直接分析；EVTX 二进制请先用「EVTX 快读」。",
    op: "forensic-trace", native: true,
  },
  {
    id: "autoflag", name: "流量分析自动出flag", path: "流量与取证\\流量分析自动出flag.py", group: "traffic",
    desc: "流量题的通用自动解题器：HTTP/FTP/DNS/TLS/USB/WebShell/SQL 注入/目录扫描一路扫过去直接找 flag。",
    usage: "python 流量分析自动出flag.py 流量.pcap", key: "扫全部包载荷 / TCP 双向流 / URL 与 Base64 片段，并合并「流量情报速览」的解压结果。",
    op: "pcap-autoflag", native: true,
  },

  /* ---------------- 体检 / 调度 ---------------- */
  {
    id: "miscscan", name: "杂项离线分析", path: "隐写与其他\\杂项离线分析.py", group: "helper",
    desc: "断网体检：类型识别、后缀不符、mini-binwalk 嵌入签名、尾部附加、分块熵、字符串、flag 扫描。",
    usage: "python 杂项离线分析.py 题目文件", key: "拿到陌生文件先跑这一遍，比逐个工具试快得多。",
    op: "file-identify", native: true,
  },
  {
    id: "ctfmisc", name: "ctf_misc", path: "隐写与其他\\ctf_misc.py", group: "helper",
    desc: "杂项调度器：把文件取证 / 流量 / 溯源 / WebShell 分发给对应工具，另带 .eml 钓鱼邮件研判。",
    usage: "python ctf_misc.py 文件或目录", key: "分发对应「万能一键」；.eml 钓鱼邮件研判对应「钓鱼邮件研判」操作。",
    op: "one-auto", ops: ["one-auto", "eml-analyze"], native: true,
  },
];

/** 搜索：名称 / 路径 / 用途 / 要点 任一命中 */
export function searchScripts(q, group) {
  const key = String(q || "").trim().toLowerCase();
  return SCRIPTS.filter((s) => {
    if (group && group !== "all" && s.group !== group) return false;
    if (!key) return true;
    return (s.name + " " + s.path + " " + s.desc + " " + s.key).toLowerCase().includes(key);
  });
}

export function scriptStats() {
  const native = SCRIPTS.filter((s) => s.native).length;
  return { total: SCRIPTS.length, native, manual: SCRIPTS.length - native };
}
