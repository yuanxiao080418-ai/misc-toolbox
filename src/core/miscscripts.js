/*
 * miscscripts.js — 把桌面「脚本」目录里那些一次性 Python 脚本的算法，
 * 移植成工作台可直接跑的原生操作（纯前端，不需要 Python / 第三方库）。
 *
 * 对应关系：
 *   乱码文本还原.py            → mojibake-fix
 *   终端录像ANSI渲染.py        → ansi-screen
 *   zlib解压.py                → zlib-unpack
 *   文件字符串提取.py（CRC 爆破）→ crc32-brute
 *   RGB矩阵可视化.py           → rgb-matrix
 *   哥斯拉/antSword流量解密.py → webshell-decrypt
 *   MP3摩斯密码提取.py         → audio-morse
 */
import { register } from "./registry.js";
import { parseCapture, buildStreams } from "./traffic.js";
import {
  strBytes, bytesStr, hexOf, fmtSize,
  gzipInflate, inflateZlib, inflateRaw, md5,
} from "./util.js";
import { ecbDecrypt, pkcs7Unpad } from "./aes.js";

const hasCJKRe = /[\u4e00-\u9fff\u3400-\u4dbf\u3040-\u30ff]/;

function asciiOnly(s) {
  return /^[\x09\x0a\x0d\x20-\x7e]*$/.test(s);
}

/* ==========================================================================
 * 1) 乱码还原（mojibake）
 * ========================================================================== */

const CP1252 = (() => {
  // 0x80~0x9F 区间的 Unicode 对应（Windows-1252 与 Latin-1 的唯一差别）
  const map = new Map([
    [0x20ac, 0x80], [0x201a, 0x82], [0x0192, 0x83], [0x201e, 0x84], [0x2026, 0x85],
    [0x2020, 0x86], [0x2021, 0x87], [0x02c6, 0x88], [0x2030, 0x89], [0x0160, 0x8a],
    [0x2039, 0x8b], [0x0152, 0x8c], [0x017d, 0x8e], [0x2018, 0x91], [0x2019, 0x92],
    [0x201c, 0x93], [0x201d, 0x94], [0x2022, 0x95], [0x2013, 0x96], [0x2014, 0x97],
    [0x02dc, 0x98], [0x2122, 0x99], [0x0161, 0x9a], [0x203a, 0x9b], [0x0153, 0x9c],
    [0x017e, 0x9e], [0x0178, 0x9f],
  ]);
  return map;
})();

/** 把「每个字符当一个字节」的乱码串折回字节；有 >255 的字符就判失败 */
function foldBytes(s, cp1252 = false) {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 256) out[i] = c;
    else if (cp1252 && CP1252.has(c)) out[i] = CP1252.get(c);
    else return null;
  }
  return out;
}

/** 用 TextDecoder 反查出「字符 → 字节」表，等价于给 GBK/Big5 造编码器 */
const encCache = new Map();
function charsetEncoder(label) {
  if (encCache.has(label)) return encCache.get(label);
  const dec = new TextDecoder(label);
  const map = new Map();
  for (let b = 0; b < 0x80; b++) map.set(String.fromCharCode(b), [b]);
  const buf = new Uint8Array(2);
  const singles = label === "gbk" ? [[0x81, 0xfe], [0x40, 0xfe]] : [[0xa1, 0xf9], [0x40, 0xfe]];
  for (let l = singles[0][0]; l <= singles[0][1]; l++) {
    for (let t = singles[1][0]; t <= singles[1][1]; t++) {
      if (t === 0x7f) continue;
      buf[0] = l; buf[1] = t;
      const ch = dec.decode(buf);
      if (ch.length === 1 && ch !== "\ufffd" && !map.has(ch)) map.set(ch, [l, t]);
    }
  }
  encCache.set(label, map);
  return map;
}

function encodeVia(str, label) {
  const map = charsetEncoder(label);
  const out = [];
  for (const ch of str) {
    const v = map.get(ch);
    if (!v) return null;
    for (const b of v) out.push(b);
  }
  return Uint8Array.from(out);
}

function tryDecode(bytes, label) {
  if (!bytes || !bytes.length) return null;
  try { return new TextDecoder(label, { fatal: false }).decode(bytes); } catch { return null; }
}

/**
 * 常用汉字表（约 340 字，覆盖日常文本与 flag 题面）。
 * 用途：区分「真中文」与「GBK 乱码凑出来的怪字」——乱码解的汉字几乎全在这张表外。
 */
const COMMON_CJK = new Set([...(
  "的一是不了人我在有他这为之大来以个中上们到说国和地也子时道出而要于就下得可你年生自会那后能对着事其里所去行过家十用发天如然作方成者多日都三小军二无同么经法当起与好看学进种将还分此心前面又定见只主没公从" +
  "想实者意无力它与长把机十民第公此已工使情明性知全又关点正业外将两高间由问很最重并物手应战向头文体政美相见被利什二等产或新己制身果加西斯月话合回特代内信表化老给世位次度门任常先海通教儿原东声提立及比员解水名真论处走义各入几口认条平系气题活尔更别打女变四神总何电数安少报才结反受目太量再感建务做接必场件计管期市直德资命山金指克许统区保至队形社便空决治展马科司五基眼书非则听白却界达光放强即像难且权思王象完设式色路记南品住告类求据程北边死张该交规万取拉格望觉术领共确传师观清今切院让识候带导争运笑飞风步改收根干造言联持组每济车亲极林服快办议往元英士证近失转夫令准布始怎呢存未远叫台单影具罗字爱击流备兵连调深商算质团集百需价花党华城石级整府离况亚请技际约示复病息究线似官火断精满支视消越器容照须九增研写称企八功吗包片史委乎查轻易早曾除农找装广显吧阿李标谈吃图念六引历首医局突专费号尽另周较注语仅考落青随选列武红响虽推势参希古众构房半节土投某案黑维革划敌致陈律足态护七兴派孩验责营星够章音跟志底站严巴例防族供效续施留讲型料终答紧黄绝奇察母京段依批群项故按河米围江织害斗双境客纪采举杀攻父苏密低朝友诉止细愿千值仍男钱破网热" +
  "助倒育属坐帝限船脸职速刻乐否刚威毛状率甚独球般普怕弹校苦创假久错承印晚兰试股拿脑预谁益阳若哪微尼继送急血惊伤素药适波夜省初喜卫源食险待述习置居劳财环排福纳欢雷警获模充负云停木游龙树疑层冷洲冲射略范竟句室异激汉村哈策演简卡罪判担州静退既衣您宗积余痛检差富灵协角占配征修皮挥胜降阶审沉坚善妈刘读超免压银买皇养伊怀执副乱抗犯追帮宣佛岁航优怪香著田铁控税左右份穿艺背阵草脚概恶块顿敢守酒岛托央户烈洋哥索胡款靠评版宝座释景顾弟登货互付伯慢欧换闻危忙核暗姐介坏讨丽良序升监临亮露永呼味野架域沙掉括舰鱼杂误湾吉减编楚肯测败屋跑梦散温困剑渐封救贵枪缺县尚毫移娘朋画班智亦耳恩短掌恐遗固席松秘谢鲁遇康幸均销钟诗藏赶剧票损忽巨炮旧端探湖叶春乡附吸予礼港雨呀板庭妇归睛饭额含顺输摇招婚脱补谓督毒油疗旅泽材灭逐莫笔亡鲜词圣择寻厂睡博勒烟授诺伦岸奥唐卖俄炸载洛健堂旁宫喝借君禁阴园谋宋避抓荣姑孙逃牙束跳顶玉镇雪午练迫爷篇肉嘴馆遍凡础洞卷坦牛宁纸诸训私庄祖丝翻暴森塔默握戏隐熟骨访弱蒙歌店鬼软典欲萨伙遭盘爸扩盖弄雄稳忘亿刺拥徒姆杨齐赛趣曲刀床迎冰虚玩析窗醒妻透购替塞努休虎扬途侵刑绿兄迅套贸毕唯谷轮库迹尤竞街促延震弃甲伟麻川申缓潜闪售灯针哲络抵朱埃抱鼓植纯夏忍页杰筑折郑贝尊吴秀混臣雅振染盛怒舞圆搞狂措姓残秋培迷诚宽宇猛摆梅毁伸摩盟末乃悲拍丁赵硬麦蒋操耶阻订彩抽赞魔纷沿喊违妹浪汇币丰蓝殊献桌啦瓦莱援译夺汽烧距裁偏符勇触课敬哭懂墙袭召罚侠厅拜巧侧韩冒债曼融惯享戴童犹乘挂奖绍厚纵障讯涉彻刊丈爆乌役描洗玛患妙镜唱烦签仙彼弗症仿倾牌陷鸟轰咱菜闭奋庆撤泪茶疾缘播朗杜奶季丹狗尾仪偷奔珠虫驻孔宜艾桥淡翼恨繁寒伴叹旦愈潮粮缩罢聚径恰挑袋灰捕徐珍幕映裂泰隔启尖忠累炎暂估泛荒偿横拒瑞忆孤鼻闹羊呆厉衡胞零穷舍码赫婆魂灾洪腿胆津俗辩胸晓劲贫仁偶辑邦恢赖圈摸仰润堆碰艇稍迟辆废净凶署壁御奉旋冬矿抬蛋晨伏吹鸡倍糊秦盾杯租骑乏隆诊奴摄丧污渡旗甘耐凭扎抢绪粗肩梁幻菲皆碎宙叔岩荡综爬荷悉蒂返井壮薄悄扫敏碍殖详迪矛霍允幅撒剩凯颗骂赏液番箱贴漫酸郎腰舒眉忧浮辛恋餐吓挺励辞艘键伍峰尺昨黎辈贯侦滑券崇扰宪绕趋慈乔阅汗枝拖墨胁插箭腊粉泥氏彭拔骗凤慧媒佩愤扑龄驱惜豪掩兼跃尸肃帕驶堡届欣惠册储飘桑闲惨洁踪勃宾频仇磨递邪撞拟滚奏巡"
).replace(/[\s\u3000]/g, "")]);

/** 还原质量打分：乱码汉字靠「常用字命中率」压制，控制符/替换符重罚 */
function fixScore(s) {
  if (!s) return -9;
  let ctrl = 0, cjk = 0, common = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (c === 0xfffd) { ctrl++; continue; }
    if (c < 0x20 && c !== 9 && c !== 10 && c !== 13) { ctrl++; continue; }
    if (c === 0x7f) { ctrl++; continue; }
    if (c >= 0x4e00 && c <= 0x9fff) { cjk++; if (COMMON_CJK.has(ch)) common++; }
  }
  const n = [...s].length || 1;
  const latin1Junk = (s.match(/[ÃÂå¤ä½ã€œ€\u00a0-\u00ff]/g) || []).length;
  const words = (s.match(/\b(?:the|and|this|that|with|from|flag|secret|password|admin|test)\b/gi) || []).length;
  let sc = 0;
  sc -= (ctrl / n) * 10;
  if (cjk >= 2) {
    const rate = common / cjk;
    sc += rate * 2.4;                       // 常用字越多越像真文本
    sc -= (1 - rate) * 1.2;                 // 生僻字越多越可疑
  }
  sc += Math.min(0.8, words * 0.25);
  sc -= Math.min(1.6, (latin1Junk / n) * 3);
  if (asciiOnly(s) && /[a-zA-Z]{3,}/.test(s)) sc += 0.4;
  return sc;
}

function mojibakeCandidates(input) {
  const s = String(input).replace(/^\uFEFF/, "");
  const out = [];
  const push = (name, text) => {
    if (text == null || text === "" || text === s) return;
    out.push({ name, text, score: fixScore(text) });
  };

  const lb = foldBytes(s, false);
  const cb = foldBytes(s, true);
  if (lb) {
    push("Latin-1 → UTF-8", tryDecode(lb, "utf-8"));
    push("Latin-1 → GBK", tryDecode(lb, "gbk"));
    push("Latin-1 → Big5", tryDecode(lb, "big5"));
    const once = tryDecode(lb, "utf-8");
    if (once) {
      const b2 = foldBytes(once, false);
      if (b2) {
        push("Latin-1 → UTF-8 ×2", tryDecode(b2, "utf-8"));
        const third = tryDecode(b2, "utf-8");
        const b3 = third ? foldBytes(third, false) : null;
        if (b3) push("Latin-1 → UTF-8 ×3", tryDecode(b3, "utf-8"));
      }
    }
  }
  if (cb) push("CP1252 → UTF-8", tryDecode(cb, "utf-8"));

  // 中文被当成本地码解错（如 浣犲ソ）：GBK/Big5 反查回原始字节再按 UTF-8 解
  for (const label of ["gbk", "big5"]) {
    const enc = encodeVia(s, label);
    if (enc) push(`${label.toUpperCase()} 反查 → UTF-8`, tryDecode(enc, "utf-8"));
  }

  out.sort((a, b) => b.score - a.score);
  return out;
}

register({
  id: "mojibake-fix",
  cat: "text",
  name: "乱码还原（mojibake）",
  desc: "把「ä½ å¥½」「浣犲ソ」「Ã¤Â½â€º」这类编码错位乱码还原。枚举 Latin-1/CP1252/GBK/Big5 反查与多层折叠，按可读性排序给出最佳结果。",
  tags: ["text", "hot"],
  params: [],
  detect(t) {
    const s = String(t || "");
    if (!s) return 0;
    if (/[ÃÂ][\u0080-\u00bf]|â€|ã€|ï¼|[\u00c0-\u00ff]{2,}/.test(s)) return 0.85;
    if (hasCJKRe.test(s) && /[\u00c0-\u00ff]/.test(s)) return 0.6;
    return 0;
  },
  run(t) {
    const cands = mojibakeCandidates(t);
    if (!cands.length) return "没有可尝试的还原路径：这段文本看起来不是编码错位产生的乱码。";
    const base = fixScore(String(t));
    const top = cands[0];
    const lines = [];
    if (top.score <= base + 0.05) {
      lines.push(
        `没有更可读的还原结果（原文可读性 ${base.toFixed(2)}，最佳候选 ${top.score.toFixed(2)}）。`,
        "这段文本很可能本来就是正常的，或者乱码已经丢字节（如「锟斤拷」「�」），无法逆推。",
        "",
        "仍然列出候选，供人工判断：",
      );
    } else {
      lines.push(top.text, "");
      lines.push(`—— 最佳路径：${top.name}（可读性 ${base.toFixed(2)} → ${top.score.toFixed(2)}）`, "");
      lines.push("── 其它候选 ──");
    }
    for (const c of cands.slice(0, 6)) {
      const head = c.text.length > 64 ? c.text.slice(0, 64) + "…" : c.text;
      lines.push(`${c.score.toFixed(2)}  ${c.name}  →  ${head.replace(/\n/g, " ")}`);
    }
    return lines.join("\n");
  },
});

/* ==========================================================================
 * 2) 终端录像 ANSI 渲染（asciinema / script / 串口日志）
 * ========================================================================== */

function renderAnsi(bytes, rows, cols) {
  const scr = Array.from({ length: rows }, () => new Array(cols).fill(" "));
  let r = 0, c = 0, saved = [0, 0];
  // 只取可打印 ASCII 段的解码器，中文按 UTF-8 手动拼
  let i = 0;
  const n = bytes.length;
  const num = (arr, k, d = 1) => (arr.length > k && arr[k] !== 0 ? arr[k] : d);

  while (i < n) {
    const b = bytes[i];
    if (b === 0x1b) {
      if (i + 1 >= n) break;
      const nx = bytes[i + 1];
      if (nx === 0x37) { saved = [r, c]; i += 2; continue; }
      if (nx === 0x38) {
        r = Math.min(Math.max(saved[0], 0), rows - 1);
        c = Math.min(Math.max(saved[1], 0), cols - 1);
        i += 2; continue;
      }
      if (nx === 0x5b) { // '['
        let j = i + 2;
        while (j < n && !(bytes[j] >= 0x40 && bytes[j] <= 0x7e)) j++;
        if (j >= n) break;
        const body = String.fromCharCode(...bytes.subarray(i + 2, j));
        const fin = String.fromCharCode(bytes[j]);
        const ps = body ? body.split(";").map((x) => (/^\d+$/.test(x) ? Number(x) : 0)) : [];
        if (fin === "H" || fin === "f") {
          r = Math.min(Math.max(num(ps, 0) - 1, 0), rows - 1);
          c = Math.min(Math.max(num(ps, 1) - 1, 0), cols - 1);
        } else if (fin === "A") r = Math.max(0, r - num(ps, 0));
        else if (fin === "B") r = Math.min(rows - 1, r + num(ps, 0));
        else if (fin === "C") c = Math.min(cols - 1, c + num(ps, 0));
        else if (fin === "D") c = Math.max(0, c - num(ps, 0));
        else if (fin === "G") c = Math.min(Math.max(num(ps, 0) - 1, 0), cols - 1);
        else if (fin === "d") r = Math.min(Math.max(num(ps, 0) - 1, 0), rows - 1);
        else if (fin === "J") {
          const m = ps.length ? ps[0] : 0;
          if (m === 2) for (let y = 0; y < rows; y++) scr[y].fill(" ");
          else if (m === 0) {
            for (let x = c; x < cols; x++) scr[r][x] = " ";
            for (let y = r + 1; y < rows; y++) scr[y].fill(" ");
          }
        } else if (fin === "K") {
          const m = ps.length ? ps[0] : 0;
          if (m === 0) for (let x = c; x < cols; x++) scr[r][x] = " ";
          else if (m === 2) scr[r].fill(" ");
        }
        i = j + 1;
        continue;
      }
      i += 2;
      continue;
    }
    if (b === 0x0d) { c = 0; i++; continue; }
    if (b === 0x0a) { r = Math.min(rows - 1, r + 1); i++; continue; }
    if (b === 0x08) { c = Math.max(0, c - 1); i++; continue; }
    if (b === 0x09) { c = Math.min(cols - 1, (Math.floor(c / 8) + 1) * 8); i++; continue; }
    if (b === 0x07 || b === 0x00) { i++; continue; }

    let ln = 1;
    if (b >= 0xf0) ln = 4; else if (b >= 0xe0) ln = 3; else if (b >= 0xc0) ln = 2;
    const ch = new TextDecoder("utf-8", { fatal: false }).decode(bytes.subarray(i, i + ln));
    if (r >= 0 && r < rows && c >= 0 && c < cols) scr[r][c] = ch;
    c = Math.min(cols - 1, c + 1);
    i += ln;
  }
  return scr;
}

register({
  id: "ansi-screen",
  cat: "filefmt",
  name: "终端录像 ANSI 渲染",
  desc: "把 asciinema / script(1) / 串口抓包这类带 ANSI 转义序列的终端录像重放到屏幕上，输出最终画面与 flag 候选。光标定位、清屏、清行、CR/LF/BS/TAB 全部支持。",
  tags: ["forensic", "terminal"],
  kind: "file",
  params: [
    { key: "rows", label: "屏幕行数", type: "number", default: 24 },
    { key: "cols", label: "屏幕列数", type: "number", default: 80 },
    { key: "numbering", label: "每行加行号", type: "bool", default: true },
  ],
  runFile(bytes, p, ctx) {
    const rows = Math.max(1, Math.min(200, Number(p.rows) || 24));
    const cols = Math.max(1, Math.min(400, Number(p.cols) || 80));
    const scr = renderAnsi(bytes, rows, cols);
    const plain = scr.map((row) => row.join(""));
    const screen = plain.map((l) => l.replace(/\s+$/, "")).join("\n");
    const full = plain.join("\n");
    const cands = [...new Set((full.match(/[A-Za-z0-9_]+\{[^}\n]{0,90}\}/g) || []))];
    const flags = [...new Set((full.match(/flag\{[^}\n]{1,90}\}/gi) || []))];
    const used = plain.filter((l) => l.trim()).length;

    const lines = [
      `${ctx.name || "录像"}　${fmtSize(bytes.length)}　按 ${rows}×${cols} 重放　有效行 ${used}`,
      "",
      "=== 最终屏幕 ===",
      p.numbering ? screen.split("\n").map((l, i) => String(i + 1).padStart(2, "0") + "|" + l).join("\n") : screen,
      "",
      "[候选字符串]",
      cands.length ? cands.map((x) => "  " + x).join("\n") : "  （最终画面上没有 xxx{...} 形式的串）",
    ];
    if (flags.length) lines.push("", "[flag]", ...flags.map((x) => "  " + x));
    return { text: lines.join("\n") };
  },
});

/* ==========================================================================
 * 3) 裸流解压（zlib / gzip / raw deflate），可递归脱壳
 * ========================================================================== */

function probeRaw(bytes) {
  // 返回候选 (模式, 偏移)
  const cands = [];
  for (let off = 0; off < Math.min(bytes.length - 2, 64); off++) {
    if (bytes[off] === 0x1f && bytes[off + 1] === 0x8b) cands.push({ mode: "gzip", off });
    else if (bytes[off] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(bytes[off + 1])) cands.push({ mode: "zlib", off });
  }
  cands.push({ mode: "deflate-raw", off: 0 });
  return cands;
}

async function tryInflate(bytes, mode) {
  try {
    if (mode === "gzip") return await gzipInflate(bytes);
    if (mode === "zlib") return await inflateZlib(bytes);
    return await inflateRaw(bytes);
  } catch { return null; }
}

function looksLikeZlibStream(b) {
  return b.length > 2 && b[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(b[1]);
}

register({
  id: "zlib-unpack",
  cat: "archive",
  name: "裸流解压（zlib/gzip/deflate）",
  desc: "文件里抠出来的 .zlib / .bin / 无头数据直接解压：自动识别 gzip / zlib / raw deflate，可在 64 字节内自动找流起点，并逐层递归脱壳。",
  tags: ["archive", "hot"],
  kind: "file",
  params: [
    { key: "layers", label: "最多递归层数", type: "number", default: 3 },
    { key: "offset", label: "手动起始偏移（空=自动）", type: "number", default: "" },
  ],
  runFile: async (bytes, p, ctx) => {
    const maxLayers = Math.max(1, Math.min(8, Number(p.layers) || 3));
    const files = [];
    const log = [];
    let buf = bytes;
    let name = ctx.name || "blob";
    let ok = false;

    for (let layer = 1; layer <= maxLayers; layer++) {
      let base = buf, startInfo = "";
      const manual = p.offset === "" || p.offset === undefined || p.offset === null ? null : Number(p.offset);
      if (manual !== null && manual >= 0 && manual < buf.length) {
        base = buf.subarray(manual);
        startInfo = `从偏移 ${manual} 起`;
      }
      const cands = manual !== null ? [{ mode: base[0] === 0x1f ? "gzip" : looksLikeZlibStream(base) ? "zlib" : "deflate-raw", off: 0 }] : probeRaw(base);
      let got = null;
      for (const c of cands) {
        const slice = base.subarray(c.off);
        const r = await tryInflate(slice, c.mode);
        if (r && r.length) {
          got = { data: r, mode: c.mode, off: c.off, consumed: slice.length };
          break;
        }
      }
      if (!got) {
        log.push(`第 ${layer} 层：没有可用压缩流${layer === 1 ? "（可能不是 zlib/gzip/deflate，或流被截断）" : "，脱壳结束"}`);
        break;
      }
      ok = true;
      const textish = (() => {
        const t = bytesStr(got.data.subarray(0, 4096));
        return /^[\x09\x0a\x0d\x20-\x7e\u4e00-\u9fff\u3000-\u30ff]*$/.test(t);
      })();
      log.push(
        `第 ${layer} 层：${got.mode}　${startInfo}流起点 +${manual === null ? got.off : 0}　` +
        `${fmtSize(buf.length)} → ${fmtSize(got.data.length)}（约 ${(buf.length / Math.max(1, got.data.length)).toFixed(1)}×）` +
        (textish ? "　内容偏文本" : "　内容偏二进制"),
      );
      name = name.replace(/\.(zlib|bin|dat|txt)$/i, "") + `_L${layer}`;
      files.push({
        name: `${name}.${textish ? "txt" : "bin"}`,
        mime: textish ? "text/plain" : "application/octet-stream",
        bytes: got.data,
      });
      buf = got.data;
      // 解出的是容器则继续剥
      const isCompressed = got.data[0] === 0x1f && got.data[1] === 0x8b
        || looksLikeZlibStream(got.data)
        || (got.data[0] === 0x50 && got.data[1] === 0x4b) // zip 交给压缩包操作，停止
        ;
      if (got.data[0] === 0x50 && got.data[1] === 0x4b) {
        log.push("解出的下一层是 ZIP，请改用「压缩包解压」操作继续。");
        break;
      }
      if (!isCompressed) break;
    }

    const finalText = bytesStr(buf);
    const showText = /^[\x09\x0a\x0d\x20-\x7e\u4e00-\u9fff\u3000-\u30ff\u2000-\u206f]{0,}$/.test(finalText.slice(0, 200)) && finalText.length < 200000;
    const head = [
      `输入 ${ctx.name || ""}　${fmtSize(bytes.length)}`,
      ...log,
      "",
      ok ? "── 最终结果 ──" : "",
      showText ? finalText.slice(0, 4000) : hexOf(buf.subarray(0, 256), " "),
      showText ? "" : `\n（二进制，前 256 字节十六进制；完整内容见下方可下载文件）`,
    ].join("\n");

    const flags = finalText.match(/flag\{[^}\n]{1,90}\}/gi);
    return { text: head + (flags ? `\n\n[flag]\n  ${[...new Set(flags)].join("\n  ")}` : ""), files };
  },
});

/* ==========================================================================
 * 4) CRC32 碰撞爆破
 * ========================================================================== */

register({
  id: "crc32-brute",
  cat: "hash",
  name: "CRC32 碰撞爆破",
  desc: "给一个 CRC32 值和字符集/长度，反查出原文（zip 里 data.txt 只留 CRC 的经典题）。支持一行一个 CRC 批量爆破、固定前缀后缀。",
  tags: ["hash", "ctf"],
  params: [
    { key: "charset", label: "字符集", type: "text", default: "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+/=" },
    { key: "len", label: "长度", type: "number", default: 4 },
    { key: "prefix", label: "固定前缀", type: "text", default: "" },
    { key: "suffix", label: "固定后缀", type: "text", default: "" },
  ],
  detect(t) {
    const s = String(t || "").trim();
    return /^(0x)?[0-9a-fA-F]{8}$/m.test(s) && s.split("\n").length <= 400 ? 0.35 : 0;
  },
  run(t, p) {
    const targets = [];
    for (const line of String(t).split(/[\r\n,;]+/)) {
      const m = line.trim().match(/^(?:0x)?([0-9a-fA-F]{8})$/);
      if (m) targets.push(parseInt(m[1], 16) >>> 0);
    }
    if (!targets.length) {
      return "请粘贴 CRC32 值（每行一个 8 位十六进制，如 0x1a2b3c4d 或 1a2b3c4d）。\n\n用法示例：\n  1a2b3c4d\n  5e8f0a11";
    }
    const charset = [...new Set(String(p.charset || "").split(""))];
    if (charset.length < 2) return "字符集至少要 2 个字符。";
    const L = Math.max(1, Math.min(8, Number(p.len) || 4));
    const prefix = strBytes(String(p.prefix || ""));
    const suffix = strBytes(String(p.suffix || ""));
    const combos = Math.pow(charset.length, L);
    if (combos > 5e7) return `组合数 ${combos.toExponential(2)} 太大（>5000 万，会卡很久），请缩短长度或缩小字符集。`;

    const codes = Uint8Array.from(charset.map((c) => c.charCodeAt(0) & 0xff));
    // 前缀的 CRC 中间态
    let c0 = 0xFFFFFFFF;
    for (const b of prefix) { const cc = (c0 ^ b) >>> 0; c0 = ((cc >>> 8) ^ CRC_TAB[cc & 0xff]) >>> 0; }
    // 第一位的中间态预表
    const base = new Uint32Array(charset.length);
    for (let a = 0; a < charset.length; a++) {
      const cc = (c0 ^ codes[a]) >>> 0;
      base[a] = ((cc >>> 8) ^ CRC_TAB[cc & 0xff]) >>> 0;
    }

    const want = new Map();
    for (const v of targets) if (!want.has(v)) want.set(v, null);
    const t0 = performance.now();
    const idx = new Uint32Array(L);
    const total = Math.round(combos);
    for (let count = 0; count < total; count++) {
      let v = base[idx[0]];
      for (let k = 1; k < L; k++) {
        const cc = (v ^ codes[idx[k]]) >>> 0;
        v = ((cc >>> 8) ^ CRC_TAB[cc & 0xff]) >>> 0;
      }
      let fin = v;
      for (const b of suffix) { const cc = (fin ^ b) >>> 0; fin = ((cc >>> 8) ^ CRC_TAB[cc & 0xff]) >>> 0; }
      fin = (fin ^ 0xFFFFFFFF) >>> 0;
      if (want.has(fin) && want.get(fin) === null) {
        let s = "";
        for (let k = 0; k < L; k++) s += charset[idx[k]];
        want.set(fin, s);
      }
      // 计数进位
      for (let k = L - 1; k >= 0; k--) {
        if (++idx[k] < charset.length) break;
        idx[k] = 0;
      }
    }
    const ms = performance.now() - t0;

    const lines = [
      `字符集 ${charset.length} 个字符　长度 ${L}　组合 ${combos.toLocaleString()}　前缀「${p.prefix || ""}」后缀「${p.suffix || ""}」`,
      `耗时 ${ms.toFixed(0)}ms`,
      "",
    ];
    let hit = 0;
    for (const v of targets) {
      const hex = v.toString(16).padStart(8, "0");
      const s = want.get(v);
      if (s) { hit++; lines.push(`0x${hex}  →  ${JSON.stringify(s)}`); }
      else lines.push(`0x${hex}  →  （该字符集/长度下无解，可加长或放开字符集）`);
    }
    lines.unshift(`命中 ${hit}/${targets.length}`);
    return lines.join("\n");
  },
});

/* CRC32 表（与 util.crc32 同源，这里需要逐步推进） */
const CRC_TAB = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

/* ==========================================================================
 * 5) RGB 矩阵可视化
 * ========================================================================== */

register({
  id: "rgb-matrix",
  cat: "imgforensic",
  name: "RGB 矩阵出图",
  desc: "题面给了一堆 (r,g,b) 三元组却看不见图？按顺序铺成像素输出 PNG：宽度留空则自动取正方形。也可直接粘 0xRRGGBB / #RRGGBB 列表。",
  tags: ["img", "misc"],
  params: [
    { key: "width", label: "每行像素数（空=自动正方形）", type: "number", default: "" },
    { key: "scale", label: "放大倍数", type: "number", default: 1 },
  ],
  detect(t) {
    const s = String(t || "");
    const n = (s.match(/\(?\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}\s*\)?/g) || []).length;
    return n >= 8 ? 0.75 : 0;
  },
  run: async (t, p) => {
    const txt = String(t);
    const pixels = [];
    const re = /\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*\)/g;
    let m;
    while ((m = re.exec(txt))) pixels.push([+m[1], +m[2], +m[3]]);
    if (!pixels.length) {
      const re2 = /#?([0-9a-fA-F]{6})\b/g;
      while ((m = re2.exec(txt))) {
        const v = parseInt(m[1], 16);
        pixels.push([(v >> 16) & 255, (v >> 8) & 255, v & 255]);
      }
    }
    if (!pixels.length) return "没找到 RGB 三元组（支持 (r,g,b) / 0xRRGGBB / #RRGGBB）。";

    const n = pixels.length;
    const w = Number(p.width) > 0 ? Math.floor(Number(p.width)) : Math.max(1, Math.round(Math.sqrt(n)));
    const h = Math.ceil(n / w);
    const scale = Math.max(1, Math.min(16, Number(p.scale) || 1));

    const cv = document.createElement("canvas");
    cv.width = w; cv.height = h;
    const cx = cv.getContext("2d");
    const img = cx.createImageData(w, h);
    for (let i = 0; i < w * h; i++) {
      const px = pixels[i] || [0, 0, 0];
      img.data[i * 4] = px[0];
      img.data[i * 4 + 1] = px[1];
      img.data[i * 4 + 2] = px[2];
      img.data[i * 4 + 3] = 255;
    }
    cx.putImageData(img, 0, 0);
    let outCanvas = cv;
    if (scale > 1) {
      outCanvas = document.createElement("canvas");
      outCanvas.width = w * scale; outCanvas.height = h * scale;
      const octx = outCanvas.getContext("2d");
      octx.imageSmoothingEnabled = false;
      octx.drawImage(cv, 0, 0, w * scale, h * scale);
    }
    const blob = await new Promise((res) => outCanvas.toBlob(res, "image/png"));
    const bytes = new Uint8Array(await blob.arrayBuffer());
    return {
      text: `像素 ${n} 个 → ${w}×${h}${scale > 1 ? `（放大 ${scale}×）` : ""}\n已输出 PNG，可在下方预览/下载。若图案是二维码，请再拖进「二维码解码」。`,
      files: [{ name: "rgb_matrix.png", mime: "image/png", bytes }],
    };
  },
});

/* ==========================================================================
 * 6) WebShell 流量解密（哥斯拉 / 冰蝎 / 蚁剑）
 * ========================================================================== */

function parseHttpMessages(buf) {
  const msgs = [];
  let i = 0;
  const n = buf.length;
  const enc = new TextDecoder("latin1");
  while (i < n) {
    // 找头部结束
    let j = -1;
    for (let k = i; k + 3 < n; k++) {
      if (buf[k] === 13 && buf[k + 1] === 10 && buf[k + 2] === 13 && buf[k + 3] === 10) { j = k; break; }
    }
    if (j < 0) break;
    const head = enc.decode(buf.subarray(i, j));
    const first = head.split("\r\n")[0] || "";
    if (!/^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|HTTP\/1\.[01])/.test(first)) { i = j + 4; continue; }
    const headers = {};
    for (const line of head.split("\r\n").slice(1)) {
      const idx = line.indexOf(":");
      if (idx > 0) headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
    }
    let pos = j + 4;
    let body;
    const te = (headers["transfer-encoding"] || "").toLowerCase();
    if (te.includes("chunked")) {
      const parts = [];
      for (;;) {
        let e = -1;
        for (let k = pos; k + 1 < n; k++) if (buf[k] === 13 && buf[k + 1] === 10) { e = k; break; }
        if (e < 0) break;
        const sizeStr = enc.decode(buf.subarray(pos, e)).split(";")[0].trim();
        const size = parseInt(sizeStr, 16);
        if (!(size > 0)) { pos = e + 2; break; }
        parts.push(buf.subarray(e + 2, e + 2 + size));
        pos = e + 2 + size + 2;
      }
      body = concat(parts);
    } else {
      const clen = parseInt(headers["content-length"] || "0", 10) || 0;
      body = buf.subarray(pos, pos + clen);
      pos += clen;
    }
    msgs.push({ first, headers, body });
    i = pos;
  }
  return msgs;
}

function concat(parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function md5hex(bytes) {
  return [...md5(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function printableRatioOf(bytes) {
  if (!bytes.length) return 0;
  let ok = 0;
  for (const b of bytes) if (b === 9 || b === 10 || b === 13 || (b >= 32 && b !== 127)) ok++;
  return ok / bytes.length;
}

function gunzipMaybe(b) {
  if (b.length > 2 && b[0] === 0x1f && b[1] === 0x8b) return gzipInflate(b).catch(() => null);
  return Promise.resolve(null);
}

/** 解密后的可读性打分 */
function plainScore(bytes) {
  if (!bytes || !bytes.length) return -1;
  const r = printableRatioOf(bytes.subarray(0, 2048));
  const t = bytesStr(bytes.subarray(0, 2048));
  let s = r * 2;
  if (/flag\{|cmdLine|whoami|methodName|system|eval|base64_decode|\$_(POST|GET|REQUEST)/i.test(t)) s += 1.2;
  if (hasCJKRe.test(t)) s += 0.2;
  return s;
}

const B64_RE = /^[A-Za-z0-9+/=\s]+$/;

/** 对一段 body 尝试所有已知解密路径 */
async function tryDecryptBody(rawBody, keys) {
  const out = [];
  const text = (() => {
    try { return new TextDecoder("latin1").decode(rawBody).trim(); } catch { return ""; }
  })();
  const variants = [];
  if (text && B64_RE.test(text.slice(0, 200)) && text.length >= 8) {
    try {
      const bin = atob(text.replace(/\s+/g, ""));
      variants.push({ label: "base64 载荷", data: Uint8Array.from(bin, (c) => c.charCodeAt(0)) });
    } catch { /* 忽略 */ }
  }
  variants.push({ label: "原始 body", data: rawBody });

  for (const v of variants) {
    for (const k of keys) {
      if (v.data.length % 16 !== 0 || v.data.length === 0) continue;
      let dec;
      try { dec = pkcs7Unpad(ecbDecrypt(k.bytes, v.data)); } catch { continue; }
      const gz = await gunzipMaybe(dec);
      const cand = gz || dec;
      const sc = plainScore(cand);
      if (sc > 0.55) out.push({ keyLabel: k.label, via: v.label, bytes: cand, score: sc });
    }
  }
  out.sort((a, b) => b.score - a.score);
  return out;
}

register({
  id: "webshell-decrypt",
  cat: "traffic",
  name: "WebShell 流量解密",
  desc: "哥斯拉 / 冰蝎 / 蚁剑 的加密流量直接解到明文：自动从流量里的马源码抠 AES 密钥，或用口令候选推算，逐个 POST 体解密并 gunzip，输出 cmdLine 与 flag。",
  tags: ["traffic", "hot", "forensic"],
  kind: "file",
  params: [
    { key: "type", label: "类型", type: "select", default: "auto",
      options: [
        { value: "auto", label: "自动（哥斯拉 / 冰蝎 / 蚁剑）" },
        { value: "godzilla", label: "哥斯拉 Godzilla（AES-ECB）" },
        { value: "behinder", label: "冰蝎 Behinder（AES-ECB）" },
        { value: "antsword", label: "蚁剑 AntSword（base64 参数）" },
      ] },
    { key: "key", label: "AES 密钥（16 字节 ASCII / 32 位 hex，空=自动找）", type: "text", default: "" },
    { key: "pass", label: "口令候选（逗号分隔）", type: "text", default: "pass,admin,cmd,shell,key,123456" },
    { key: "godkey", label: "哥斯拉「密钥」字段（默认 key）", type: "text", default: "key" },
  ],
  runFile: async (bytes, p, ctx) => {
    const cap = parseCapture(bytes);
    const { streams } = buildStreams(cap.packets, cap.linktype);
    const enc = new TextDecoder("latin1");
    const rawText = enc.decode(bytes);

    // 1) 收集密钥来源
    const keys = [];
    const pushKey = (bytesKey, label) => {
      if (!bytesKey || !bytesKey.length || ![16, 24, 32].includes(bytesKey.length)) return;
      const hex = [...bytesKey].map((b) => b.toString(16).padStart(2, "0")).join("");
      if (keys.some((k) => k.hex === hex)) return;
      keys.push({ bytes: bytesKey, hex, label });
    };

    if (p.key) {
      const s = String(p.key).trim();
      if (/^[0-9a-fA-F]{32}$/.test(s)) pushKey(Uint8Array.from(s.match(/../g).map((h) => parseInt(h, 16))), `手填 hex（${s.length / 2}B）`);
      else if (/^[0-9a-fA-F]{64}$/.test(s)) pushKey(Uint8Array.from(s.match(/../g).map((h) => parseInt(h, 16))), "手填 hex（32B）");
      else pushKey(strBytes(s), `手填 ASCII「${s}」`);
    }

    // 马源码里的 xc="..."（哥斯拉 JSP/PHP 生成的连接密钥）
    const keyRe = /(?:xc|key|secret|aeskey)\s*=\s*["']([0-9a-fA-F]{16}|[0-9a-fA-F]{32}|[ -~]{16})["']/g;
    let km;
    while ((km = keyRe.exec(rawText))) {
      const v = km[1];
      if (/^[0-9a-fA-F]{32}$/.test(v)) pushKey(Uint8Array.from(v.match(/../g).map((h) => parseInt(h, 16))), `源码 hex「${v}」`);
      else pushKey(strBytes(v), `源码「${v}」`);
    }

    // 口令候选 → 冰蝎 md5(pass)[0:16] / 哥斯拉 md5(pass+godkey)[0:16]
    const passes = String(p.pass || "").split(/[,，\s]+/).filter(Boolean);
    for (const pw of passes) {
      const h = md5hex(strBytes(pw));
      pushKey(strBytes(h.slice(0, 16)), `md5(${pw}) 前 16 位`);
      const g = md5hex(strBytes(pw + (p.godkey || "key")));
      pushKey(strBytes(g.slice(0, 16)), `md5(${pw}+${p.godkey || "key"}) 前 16 位`);
      const g2 = md5hex(strBytes(pw));
      pushKey(strBytes(g2.slice(0, 16)), `md5(${pw}) 前 16 位（哥斯拉变体）`);
    }

    // 2) 逐流向解析 HTTP 并解密
    const flowRows = [];
    const plainAll = [];
    let tried = 0;
    for (const s of streams.values()) {
      for (const dir of ["c2s", "s2c"]) {
        const buf = s.pieces[dir];
        if (!buf || !buf.length) continue;
        const head = enc.decode(buf.subarray(0, 64));
        if (!/^(GET|POST|HTTP\/1\.[01])/.test(head.replace(/^\x00+/, "").trim())) continue;
        if (!buf.includes(0x50)) continue; // 粗筛：含 'P'
        const msgs = parseHttpMessages(buf);
        for (const m of msgs) {
          if (!m.body || m.body.length < 16) continue;
          tried++;
          const hits = await tryDecryptBody(m.body, keys);
          if (!hits.length) continue;
          const best = hits[0];
          const txt = bytesStr(best.bytes);
          plainAll.push(txt);
          const cmd = (txt.match(/cmdLine[\s\S]{0,300}/) || [""])[0].replace(/[\x00-\x1f]/g, " ").slice(0, 200);
          const kind = /^HTTP\//.test(m.first) ? "响应" : "请求";
          flowRows.push(
            `[${s.key}] ${kind}　${m.first.slice(0, 60)}\n` +
            `  密钥：${best.keyLabel}　路径：${best.via}　明文 ${best.bytes.length} 字节\n` +
            (cmd ? `  cmdLine：${cmd}\n` : "") +
            `  ${txt.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, "·").slice(0, 240).replace(/\n/g, "\n  ")}`,
          );
        }
      }
    }

    const flags = [...new Set((plainAll.join("\n").match(/flag\{[^}\n]{1,90}\}/gi) || []))];
    const lines = [
      `${ctx.name || "流量包"}　${fmtSize(bytes.length)}　包数 ${cap.packets.length}　TCP 流 ${streams.size}`,
      `尝试解密的报文 ${tried} 个　命中 ${flowRows.length} 个　候选密钥 ${keys.length} 个`,
      "",
      keys.length ? "候选密钥：" + keys.slice(0, 8).map((k) => `${k.label} → ${k.hex.slice(0, 16)}…`).join("；") : "没有可用密钥（可在参数里手填，或补口令候选）",
      "",
      flowRows.length ? "── 解密结果 ──" : "── 未命中 ──",
      ...flowRows.slice(0, 24),
      flowRows.length > 24 ? `\n（其余 ${flowRows.length - 24} 条略）` : "",
    ];
    if (flags.length) lines.push("", "[flag]", ...flags.map((f) => "  " + f));

    if (!flowRows.length) {
      lines.push(
        "",
        "排查顺序：",
        "1) 先跑「WebShell 流量识别」确认马的类型；",
        "2) 冰蝎 v4 走 RSA 协商，抓到的 AES 密钥只对当次会话有效，需要先拿协商包；",
        "3) 口令不对时，把可能的 pass 全部塞进「口令候选」，会同时试 md5(pass) 与 md5(pass+key)；",
        "4) 明文字节数不是 16 的倍数说明取到的不是 AES 段（可能需要先 base64 解码整段）。",
      );
    }
    return { text: lines.join("\n") };
  },
});

/* ==========================================================================
 * 7) 音频摩斯自动提取
 * ========================================================================== */

const MORSE_MAP = {
  ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G",
  "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N",
  "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T", "..-": "U",
  "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y", "--..": "Z",
  "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4", ".....": "5",
  "-....": "6", "--...": "7", "---..": "8", "----.": "9",
  ".-.-.-": ".", "--..--": ",", "..--..": "?", "-..-.": "/", "-....-": "-", "-.--.": "(",
  "-.--.-": ")", ".--.-.": "@", "---...": ":", "-.-.-.": ";", "-...-": "=", ".-.-.": "+",
};

function otsu(hist) {
  // 简化：直接取最大值的 22% 作阈值（音频包络的噪声底一般远低于峰值）
  let peak = 0;
  for (const v of hist) if (v > peak) peak = v;
  return peak * 0.22;
}

register({
  id: "audio-morse",
  cat: "audio",
  name: "音频摩斯自动提取",
  desc: "wav/mp3/ogg 里的滴滴答答自动还原成摩斯再出文本：包络阈值、点/划自动聚类（含 WPM 估算），反相摩斯也能解。",
  tags: ["audio", "hot", "ctf"],
  kind: "file",
  params: [
    { key: "invert", label: "反相（把静音当信号）", type: "bool", default: false },
    { key: "thr", label: "阈值系数（0=自动）", type: "number", default: "" },
    { key: "unit", label: "点时长 ms（0=自动）", type: "number", default: "" },
  ],
  runFile: async (bytes, p, ctx) => {
    const AC = window.AudioContext || window.webkitAudioContext;
    const ac = new AC();
    let audio;
    try {
      audio = await ac.decodeAudioData(bytes.slice().buffer);
    } catch (e) {
      await ac.close();
      throw new Error("音频解码失败（浏览器支持 wav/mp3/ogg/m4a）：" + e.message);
    }
    const sr = audio.sampleRate;
    const ch = audio.getChannelData(0);
    await ac.close();

    // 包络：5ms RMS
    const win = Math.max(1, Math.round(sr * 0.005));
    const env = new Float32Array(Math.floor(ch.length / win));
    for (let i = 0; i < env.length; i++) {
      let sum = 0;
      for (let j = 0; j < win; j++) { const v = ch[i * win + j] || 0; sum += v * v; }
      env[i] = Math.sqrt(sum / win);
    }
    const thr = p.thr === "" || p.thr === undefined || p.thr === null
      ? otsu(env)
      : Math.max(0.001, Number(p.thr));
    // 反相：交换「有信号/无信号」
    const on = new Uint8Array(env.length);
    for (let i = 0; i < env.length; i++) on[i] = (env[i] > thr ? 1 : 0) ^ (p.invert ? 1 : 0);

    // 合并极短碎片（<8ms 的抖动）
    const minRun = Math.max(1, Math.round(0.008 / 0.005));
    const runs = [];
    let cur = on[0], len = 1;
    for (let i = 1; i < on.length; i++) {
      if (on[i] === cur) len++;
      else { runs.push({ v: cur, len }); cur = on[i]; len = 1; }
    }
    runs.push({ v: cur, len });
    for (let i = 0; i < runs.length; i++) {
      if (runs[i].len < minRun && i > 0 && i < runs.length - 1) {
        runs[i - 1].len += runs[i].len + runs[i + 1].len;
        runs.splice(i, 2);
        i--;
      }
    }

    const onRuns = runs.filter((r) => r.v === 1).map((r) => r.len * 0.005);
    if (onRuns.length < 2) {
      return `没有检测到稳定的音调脉冲（阈值 ${thr.toFixed(4)}，音频时长 ${(ch.length / sr).toFixed(1)}s）。\n可试：调「阈值系数」到 0.01~0.05 之间，或勾上「反相」。`;
    }

    // 点/划聚类：两个中心，交替迭代 8 次
    const sorted = [...onRuns].sort((a, b) => a - b);
    let dot = sorted[0], dash = sorted[sorted.length - 1];
    if (dot === dash) dash = dot * 3;
    for (let it = 0; it < 8; it++) {
      const g1 = [], g2 = [];
      for (const d of onRuns) (Math.abs(d - dot) <= Math.abs(d - dash) ? g1 : g2).push(d);
      if (g1.length) dot = g1.reduce((a, b) => a + b, 0) / g1.length;
      if (g2.length) dash = g2.reduce((a, b) => a + b, 0) / g2.length;
    }
    const manualUnit = Number(p.unit) > 0 ? Number(p.unit) / 1000 : 0;
    const unit = manualUnit || dot;
    const dashThr = dash > dot * 1.6 ? (dot + dash) / 2 : unit * 2;

    // 拼摩斯
    let code = "";
    const outChars = [];
    for (const r of runs) {
      const sec = r.len * 0.005;
      if (r.v === 1) code += sec >= dashThr ? "-" : ".";
      else {
        if (sec >= unit * 5) { if (code) { outChars.push(code); code = ""; } outChars.push("/"); }
        else if (sec >= unit * 2) { if (code) { outChars.push(code); code = ""; } }
      }
    }
    if (code) outChars.push(code);

    let text = "";
    const unknown = [];
    for (const c of outChars) {
      if (c === "/") { text += " "; continue; }
      const ch2 = MORSE_MAP[c];
      if (ch2) text += ch2;
      else { text += "?"; unknown.push(c); }
    }
    const wpm = unit > 0 ? (1200 / (unit * 1000)).toFixed(1) : "?";

    const flags = [...new Set((text.match(/flag\{[^}]{1,90}\}/gi) || []))];
    const lines = [
      `${ctx.name || "音频"}　${(ch.length / sr).toFixed(2)}s　采样率 ${sr}Hz`,
      `阈值 ${thr.toFixed(4)}　点 ${(dot * 1000).toFixed(0)}ms　划 ${(dash * 1000).toFixed(0)}ms　约 ${wpm} WPM　脉冲 ${onRuns.length} 段`,
      "",
      "── 摩斯 ──",
      outChars.join(" ").slice(0, 1200),
      "",
      "── 文本 ──",
      text.trim() || "（空）",
    ];
    if (unknown.length) lines.push("", `未识别码 ${unknown.length} 个：${[...new Set(unknown)].slice(0, 10).join(" ")}（可能是点划边界夹得太近，调阈值/点时长再试）`);
    if (flags.length) lines.push("", "[flag]", ...flags.map((f) => "  " + f));
    return { text: lines.join("\n") };
  },
});
