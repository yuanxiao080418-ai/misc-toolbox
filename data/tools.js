/*
 * tools.js — 本地工具索引（源自 D:\网络安全杂项学习\Misc 的实际工具目录）。
 * 字段：cat 分组 / name 名称 / path 相对路径 / desc 用途 / tip 使用要点 / url 官方或下载页（空串=随盘自带、无官方下载页） / op 本工具对应能力
 */
export const TOOL_ROOT = "D:\\网络安全杂项学习\\Misc";

export const TOOL_GROUPS = [
  { id: "all", name: "全部" },
  { id: "img", name: "图片隐写" },
  { id: "audio", name: "音频隐写" },
  { id: "code", name: "编码转换" },
  { id: "file", name: "文件 / 压缩" },
  { id: "net", name: "流量 / 取证" },
  { id: "qr", name: "二维码 / 识别" },
  { id: "misc", name: "综合 / 其他" },
];

export const TOOLS = [
  { cat: "img", name: "Stegsolve", path: "隐写与其他\\Stegsolve", desc: "多通道图像分析鼻祖：逐通道、位平面、帧浏览、颜色运算。", tip: "Frame Browser 看 GIF/APNG 帧；Channel 里 R-G、B-G 找色差隐写。", url: "https://github.com/Giotino/stegsolve", op: "色道运算、位平面视图" },
  { cat: "img", name: "Steghide", path: "隐写与其他\\Steghide图片隐写", desc: "JPEG/BMP/WAV 嵌入与提取（口令）。", tip: "steghide extract -sf x.jpg；无口令也要求回车。", url: "http://steghide.sourceforge.net/", op: "steghide 提取（内置 WASM）" },
  { cat: "img", name: "Stegdetect / Steganabara", path: "隐写与其他\\隐写检测stegdetect", desc: "JPEG 隐写检测（JSteg/JPHide/OutGuess/F5）与可视化分析。", tip: "stegdetect -s 敏感度 x.jpg 先判工具再提取。", url: "https://www.outguess.org/download.php", op: "JPEG 隐写检测指引" },
  { cat: "img", name: "JPHide / JPSeek", path: "隐写与其他\\JPEG隐写JPHide", desc: "老牌 JPEG 隐写，靠口令 + Blowfish。", tip: "jpseek in.jpg out.bin 输口令；爆破用 jphswin 的字典模式。", url: "https://github.com/h3xx/jphs", op: "JPEG 隐写检测指引" },
  { cat: "img", name: "OutGuess", path: "隐写与其他\\JPEG隐写OutGuess", desc: "保持 DCT 统计的 JPEG 隐写。", tip: "outguess -r -k key in.jpg out.txt。", url: "https://www.outguess.org/", op: "JPEG 隐写检测指引" },
  { cat: "img", name: "F5 / DigDeep", path: "隐写与其他\\F5隐写", desc: "F5 算法 JPEG 隐写与其提取器。", tip: "java -jar DigDeep.jar x.jpg 0 0（口令空）。", url: "https://github.com/matthewgao/F5-steganography", op: "JPEG 隐写检测指引" },
  { cat: "img", name: "双图盲水印", path: "隐写与其他\\双图盲水印", desc: "两张图做频域盲水印嵌入/提取（blend 与原图对比）。", tip: "python bwm.py decode 原图 水印图 out.png；需要原图或同源图。", url: "https://github.com/guofei9987/blind_watermark", op: "双图差异（近似肉眼化）" },
  { cat: "img", name: "ImageSteganography", path: "隐写与其他\\图片隐写ImageSteganography", desc: "GUI 图隐写（LSB/追加），适合新手对照验证。", tip: "解码时选对通道与位序，否则出乱码。", url: "https://github.com/search?q=ImageSteganography&type=repositories", op: "LSB 隐写提取" },
  { cat: "img", name: "pngcheck", path: "隐写与其他\\PNG检查pngcheck", desc: "PNG 块级校验工具：CRC 错、块长度错、尾部多余数据一眼看出。", tip: "pngcheck -v x.png；-f 强制继续解析损坏文件。", url: "http://www.libpng.org/pub/png/apps/pngcheck.html", op: "PNG 块解析" },
  { cat: "img", name: "bpg / apngdis", path: "隐写与其他\\bpg-0.9.8-win64", desc: "BPG 图像编解码；apngdis 拆 APNG 帧。", tip: "apngdis x.png frame_ 输出逐帧 PNG + delay 信息。", url: "https://bellard.org/bpg/", op: "APNG 帧提取" },
  { cat: "img", name: "Ulead GIF Animator", path: "隐写与其他\\GIF帧编辑UleadGIFAnimator", desc: "GIF 逐帧编辑/导出，老牌可视化改帧。", tip: "导出每帧到 BMP，再比对差异帧。", url: "https://archive.org/search?query=Ulead%20GIF%20Animator", op: "GIF 帧提取" },
  { cat: "img", name: "wbStego / OurSecret", path: "隐写与其他\\wbStego4.3open", desc: "白底隐写（文本/文件藏在空白与位图低位）。", tip: "wbStego 支持 HTML/PDF 载体，提取时要选对载体类型。", url: "https://bailer.at/wbstego/pr_4ixopen.htm", op: "空白字符隐写、LSB" },
  { cat: "img", name: "OpenPuff 类（信息隐藏探测提取）", path: "隐写与其他\\信息加密隐藏和探测提取的工具", desc: "多媒体多载体隐写，常带口令与多算法。", tip: "优先看题目是否给了算法序号/口令提示。", url: "https://embeddedsw.net/OpenPuff_Steganography_Home.html", op: "steghide 提取" },
  { cat: "img", name: "MagicEXIF / exiftool", path: "隐写与其他\\exiftool-13.41_64", desc: "EXIF 全字段读取与编辑。", tip: "exiftool -a -G1 -u x.jpg 看全部段，含隐藏注释。", url: "https://exiftool.org/", op: "JPEG 结构与 EXIF" },
  { cat: "img", name: "图片解码器 / CodeView", path: "隐写与其他\\图片解码器", desc: "万能图片查看与原始字节查看（乱码排查）。", tip: "改扩展名无效时用它强开，判断真实压缩格式。", url: "", op: "文件类型识别" },

  { cat: "audio", name: "MP3Stego", path: "隐写与其他\\MP3隐写MP3Stego", desc: "MP3 藏数据（LSB of parity），需口令。", tip: "decode -X -P pass s.mp3；无口令时试空串。", url: "http://www.petitcolas.net/steganography/mp3stego/", op: "MP3 帧 / ID3" },
  { cat: "audio", name: "DeepSound 2.0", path: "隐写与其他\\DeepSound 2.0", desc: "音频藏文件（WAV/FLAC/MP3），GUI 带口令。", tip: "Extract 时先试空口令，再看频谱有没有提示。", url: "https://github.com/herjoizm/DeepSound", op: "音频频谱图、WAV 结构" },
  { cat: "audio", name: "Audacity", path: "（常用外部工具）", desc: "看频谱、反转、变速、声道分离。", tip: "频谱视图切「频谱图」+ 对数刻度，高频段常有字。", url: "https://www.audacityteam.org/download/", op: "音频频谱图" },

  { cat: "code", name: "CyberChef", path: "隐写与其他\\CyberChef-master", desc: "编码/加密/取证瑞士军刀，可链式配方。", tip: "本工具覆盖常用编码；AES/RSA/复杂协议仍建议 CyberChef。", url: "https://gchq.github.io/CyberChef/", op: "全部编码类操作" },
  { cat: "code", name: "ToolsFx", path: "隐写与其他\\ToolsFx-1.19.0-withjre-win-x64", desc: "CTF 综合工具集（编码、隐写、流量、逆向小工具）。", tip: "内置爆破与批量解码，适合二次验证。", url: "https://github.com/Leon406/ToolsFx", op: "一把梭" },
  { cat: "code", name: "Jother / JSFuck 编解码", path: "隐写与其他\\Jother编码解密", desc: "只用 []()!+ 的 JS 混淆，执行即还原。", tip: "浏览器控制台或 Node 直接运行；注意别在题目服务器跑。", url: "https://jsfuck.com/", op: "中文本土编码识别" },
  { cat: "code", name: "Brainfuck 工具集", path: "隐写与其他\\Brainfuck语言工具集", desc: "BF / Ook! / 变体解释器与转换器。", tip: "先转标准 BF 再执行，输出常是 ASCII。", url: "https://github.com/search?q=brainfuck+interpreter&type=repositories", op: "Brainfuck 执行、Ook! 转 BF" },
  { cat: "code", name: "多功能编码工具 V5 / 小葵转码器", path: "隐写与其他\\多功能编码工具V5", desc: "中文友好的批量编码转换（base/url/unicode）。", tip: "批量处理多行时用它更快。", url: "https://www.onlinedown.net/soft/1164033.html", op: "文本 / 传输编码" },
  { cat: "code", name: "进制转换四合一 / Converter", path: "隐写与其他\\进制转换四合一", desc: "2/8/10/16 进制互转与文本互转。", tip: "注意大端小端与每字节补零。", url: "", op: "任意进制转换" },
  { cat: "code", name: "ASCII 转换 / NoHack", path: "隐写与其他\\ASCII转换", desc: "ASCII/字符/十六进制对照与转换。", tip: "对照表可快速看出偏移规律（凯撒/ROT）。", url: "", op: "文本 ↔ 二进制、ASCII" },
  { cat: "code", name: "Base64 大小写爆破", path: "隐写与其他\\Base64大小写爆破", desc: "大小写被破坏时的穷举脚本（Python2）。", tip: "位置多时用关键字过滤，否则组合爆炸。", url: "", op: "Base64 大小写爆破" },
  { cat: "code", name: "URL / Unicode / UTF7 编码器", path: "隐写与其他\\URL编码", desc: "各类百分号、%u、UTF-7 编码转换。", tip: "UTF-7 常见于绕过过滤与老邮件。", url: "", op: "URL、Unicode 转义、UTF-7" },

  { cat: "file", name: "7-Zip / WinRAR", path: "（系统工具）", desc: "压缩包查看与解压；看「信息」能识别伪加密与算法。", tip: "7z l -slt x.zip 看 Method 与 Encrypted 字段。", url: "https://www.7-zip.org/", op: "ZIP 结构 / 伪加密" },
  { cat: "file", name: "APK 伪加密处理", path: "隐写与其他\\APK伪加密处理", desc: "改 zip 标志位修复 APK/zip 伪加密。", tip: "原理同本工具「ZIP 伪加密修复」：清 bit0。", url: "", op: "ZIP 伪加密修复" },
  { cat: "file", name: "puzzlesolve", path: "隐写与其他\\puzzlesolve", desc: "拼图/滑块类题目求解（图像分割重排）。", tip: "先按题目给的块大小切图，再穷举排列或按边缘相关性排序。", url: "https://github.com/search?q=puzzlesolve&type=repositories", op: "图像分析" },
  { cat: "file", name: "FTK Imager", path: "流量与取证\\网络流量分析\\FTK_Imager 4.2.0", desc: "磁盘/内存镜像与取证浏览，挂载 E01。", tip: "先 Add Evidence 再导出文件；支持预览删除文件。", url: "https://www.exterro.com/digital-forensics-software/ftk-imager", op: "文件类型识别、磁盘镜像指引" },

  { cat: "net", name: "Wireshark", path: "流量与取证\\网络流量分析\\Wireshark", desc: "流量分析标准工具：跟踪流、导出对象、TLS 解密。", tip: "统计→协议分层；文件→导出对象→HTTP 拿文件。", url: "https://www.wireshark.org/download.html", op: "HTTP 对象提取、TCP 流导出" },
  { cat: "net", name: "CTF-NetA", path: "流量与取证\\CTF-NetA-V2.11.15、", desc: "CTF 流量一键分析（自动找 flag/文件/USB）。", tip: "先跑自动分析，再回 Wireshark 定位细节。", url: "https://github.com/Arinue/CTF-NetA", op: "流量总览" },
  { cat: "net", name: "Volatility 3", path: "流量与取证\\内存取证\\Volatility 3 .txt", desc: "内存取证框架。", tip: "windows.info → pslist → cmdline → filescan → dumpfiles。", url: "https://github.com/volatilityfoundation/volatility3", op: "内存镜像格式识别" },
  { cat: "net", name: "mimikatz", path: "流量与取证\\内存取证\\mimikatz-master", desc: "抓内存明文口令/哈希（取证演示）。", tip: "sekurlsa::logonpasswords；需管理员与调试权限。", url: "https://github.com/gentilkiwi/mimikatz", op: "Windows 痕迹清单" },
  { cat: "net", name: "ProcDump", path: "流量与取证\\Procdump", desc: "进程内存转储，配合取证分析。", tip: "procdump -ma <pid> out.dmp 再上 Volatility。", url: "https://learn.microsoft.com/sysinternals/downloads/procdump", op: "内存镜像格式识别" },
  { cat: "net", name: "360 星图日志分析", path: "流量与取证\\日志分析360星图", desc: "Web 日志自动分析（攻击识别、统计报表）。", tip: "导入 access.log 自动出攻击类型分布。", url: "https://www.jb51.net/softs/270178.html", op: "Web 日志统计" },
  { cat: "net", name: "LogViewer", path: "流量与取证\\日志查看器", desc: "超大日志快速浏览与关键字过滤。", tip: "先 grep 可疑 IP，再看上下文时间线。", url: "", op: "日志时间线" },

  { cat: "qr", name: "QR Research / CodeTwo", path: "隐写与其他\\QR_Research1.1.2.2", desc: "二维码识别与结构信息查看（含纠错等级）。", tip: "识别失败时先放大/二值化，再补三个定位角。", url: "https://www.onlinedown.net/soft/575593.htm", op: "二维码 / 条码解码" },
  { cat: "qr", name: "二维码生成 / Psytec 编辑", path: "隐写与其他\\二维码生成", desc: "生成与逐模块编辑二维码（拼图、遮挡题）。", tip: "按模块网格对齐后逐格修复，再用手机扫验证。", url: "https://www.psytec.co.jp/", op: "二维码结构分析" },
  { cat: "qr", name: "验证码识别", path: "隐写与其他\\验证码识别", desc: "OCR/验证码识别（部分题给大量验证码图片）。", tip: "先二值化切字符，再套模板或 tesseract。", url: "", op: "图像分析" },

  { cat: "misc", name: "Minecraft / NBT 工具（NBTExplorer）", path: "（外部，常用）", desc: "直接浏览存档 NBT 树。", tip: "region 里找 CommandBlock/Sign 的 Text1..4 字段。", url: "https://github.com/jaquadro/NBTExplorer", op: "NBT 解析、存档区块扫描" },
  { cat: "misc", name: "按键精灵记录还原", path: "隐写与其他\\按键精灵鼠标轨迹还原", desc: "把脚本/记录还原成操作轨迹（画图看字）。", tip: "坐标序列画折线，或按时间戳还原击键顺序。", url: "https://www.anjian.com/", op: "日志时间线" },
  { cat: "misc", name: "Audacity / Sonic Visualiser", path: "（外部）", desc: "音频深分析（频谱、语谱、隐藏图像）。", tip: "频谱图切高分辨率，缩小时间轴看整体图案。", url: "https://www.sonicvisualiser.org/", op: "音频频谱图" },
];

export function searchTools(q, cat) {
  let list = TOOLS;
  if (cat && cat !== "all") list = list.filter((t) => t.cat === cat);
  if (!q) return list;
  const k = q.toLowerCase();
  return list.filter((t) => (t.name + t.desc + t.tip + t.path + (t.url || "")).toLowerCase().includes(k));
}
