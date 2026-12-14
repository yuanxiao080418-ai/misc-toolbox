/*
 * aes.js — 纯 JS AES（128 / 192 / 256，ECB + CBC，PKCS#7）
 *
 * 用途：给「与佛论禅」（AES-256-CBC，密钥硬编码在服务端）与
 *      「哥斯拉 / 冰蝎 / 蚁剑 流量解密」（AES-128-ECB）提供底层。
 *
 * 说明：WebCrypto 的 AES-CBC 会自动做 PKCS#7 去填充，遇到非填充块会直接抛错，
 *      无法当作 ECB 用；因此这里自己实现分组运算，行为与 Java 的
 *      Cipher.getInstance("AES")（= ECB/PKCS5Padding）完全一致。
 *
 * S 盒由 GF(2^8) 求逆 + 仿射变换现场生成，避免手抄 256 项出错。
 * AES 核心结构与 dragonxash/yufolunchan-offline 的纯 JS 实现同源（MIT），
 * 此处泛化到三种密钥长度并补充 ECB。
 */

/* ---------------- 基础表 ---------------- */
const T = (() => {
  const exp = new Uint8Array(512), log = new Uint8Array(256);
  let x = 1;
  for (let i = 0; i < 255; i++) {
    exp[i] = x; log[x] = i;
    x ^= (x << 1) ^ ((x & 0x80) ? 0x1b : 0);
    x &= 0xff;
  }
  for (let i = 255; i < 512; i++) exp[i] = exp[i - 255];
  const inv = new Uint8Array(256);
  for (let i = 1; i < 256; i++) inv[i] = exp[255 - log[i]];
  const rotl8 = (v, n) => ((v << n) | (v >> (8 - n))) & 0xff;
  const SBOX = new Uint8Array(256), INV = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    const b = inv[i];
    const s = (b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63) & 0xff;
    SBOX[i] = s; INV[s] = i;
  }
  const mul = (a, b) => (a && b) ? exp[log[a] + log[b]] : 0;
  const M = new Uint8Array(15 * 256);
  const at = (m, i) => m * 256 + i;
  for (let i = 0; i < 256; i++) {
    M[at(2, i)] = mul(i, 2); M[at(3, i)] = mul(i, 3);
    M[at(9, i)] = mul(i, 9); M[at(11, i)] = mul(i, 11);
    M[at(13, i)] = mul(i, 13); M[at(14, i)] = mul(i, 14);
  }
  return { SBOX, INV, M, at };
})();
const SBOX = T.SBOX, INV_SBOX = T.INV, M = T.M, at = T.at;

function subWord(w) {
  return (((SBOX[(w >>> 24) & 0xff] << 24) | (SBOX[(w >>> 16) & 0xff] << 16) |
    (SBOX[(w >>> 8) & 0xff] << 8) | SBOX[w & 0xff]) >>> 0);
}

/* ---------------- 密钥扩展 ---------------- */
export function expandKey(key) {
  const Nk = key.length / 4;
  if (Nk !== 4 && Nk !== 6 && Nk !== 8) throw new Error("AES 密钥长度必须是 16 / 24 / 32 字节（当前 " + key.length + "）");
  const Nr = Nk + 6;
  const w = new Array(4 * (Nr + 1));
  for (let i = 0; i < Nk; i++) {
    w[i] = ((key[4 * i] << 24) | (key[4 * i + 1] << 16) | (key[4 * i + 2] << 8) | key[4 * i + 3]) >>> 0;
  }
  let rcon = 1;
  for (let i = Nk; i < w.length; i++) {
    let t = w[i - 1];
    if (i % Nk === 0) {
      t = ((t << 8) | (t >>> 24)) >>> 0;
      t = (subWord(t) ^ (rcon << 24)) >>> 0;
      rcon = ((rcon << 1) ^ ((rcon & 0x80) ? 0x1b : 0)) & 0xff;
    } else if (Nk > 6 && i % Nk === 4) {
      t = subWord(t);
    }
    w[i] = (w[i - Nk] ^ t) >>> 0;
  }
  const rk = new Uint8Array(16 * (Nr + 1));
  let k = 0;
  for (let r = 0; r <= Nr; r++) {
    for (let c = 0; c < 4; c++) {
      const v = w[r * 4 + c];
      rk[k++] = (v >>> 24) & 0xff;
      rk[k++] = (v >>> 16) & 0xff;
      rk[k++] = (v >>> 8) & 0xff;
      rk[k++] = v & 0xff;
    }
  }
  return { Nr, rk };
}

/* ---------------- 分组运算 ---------------- */
const tmp = new Uint8Array(16);

export function encryptBlock(ks, inp, io = 0, out = inp, oo = 0) {
  const { rk, Nr } = ks;
  const s = new Uint8Array(16);
  for (let i = 0; i < 16; i++) s[i] = inp[io + i] ^ rk[i];
  for (let round = 1; round <= Nr; round++) {
    for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];
    for (let c = 0; c < 4; c++) {
      for (let r = 0; r < 4; r++) tmp[r + 4 * c] = s[r + 4 * ((c + r) % 4)];
    }
    if (round !== Nr) {
      for (let c = 0; c < 4; c++) {
        const b = 4 * c;
        const a0 = tmp[b], a1 = tmp[b + 1], a2 = tmp[b + 2], a3 = tmp[b + 3];
        tmp[b] = M[at(2, a0)] ^ M[at(3, a1)] ^ a2 ^ a3;
        tmp[b + 1] = a0 ^ M[at(2, a1)] ^ M[at(3, a2)] ^ a3;
        tmp[b + 2] = a0 ^ a1 ^ M[at(2, a2)] ^ M[at(3, a3)];
        tmp[b + 3] = M[at(3, a0)] ^ a1 ^ a2 ^ M[at(2, a3)];
      }
    }
    for (let i = 0; i < 16; i++) s[i] = tmp[i] ^ rk[round * 16 + i];
  }
  for (let i = 0; i < 16; i++) out[oo + i] = s[i];
  return out;
}

export function decryptBlock(ks, inp, io = 0, out = inp, oo = 0) {
  const { rk, Nr } = ks;
  const s = new Uint8Array(16);
  for (let i = 0; i < 16; i++) s[i] = inp[io + i] ^ rk[Nr * 16 + i];
  for (let round = Nr - 1; round >= 0; round--) {
    for (let c = 0; c < 4; c++) {
      for (let r = 0; r < 4; r++) tmp[r + 4 * c] = s[r + 4 * ((c - r + 4) % 4)];
    }
    for (let i = 0; i < 16; i++) tmp[i] = INV_SBOX[tmp[i]];
    for (let i = 0; i < 16; i++) tmp[i] ^= rk[round * 16 + i];
    if (round !== 0) {
      for (let c = 0; c < 4; c++) {
        const b = 4 * c;
        const a0 = tmp[b], a1 = tmp[b + 1], a2 = tmp[b + 2], a3 = tmp[b + 3];
        tmp[b] = M[at(14, a0)] ^ M[at(11, a1)] ^ M[at(13, a2)] ^ M[at(9, a3)];
        tmp[b + 1] = M[at(9, a0)] ^ M[at(14, a1)] ^ M[at(11, a2)] ^ M[at(13, a3)];
        tmp[b + 2] = M[at(13, a0)] ^ M[at(9, a1)] ^ M[at(14, a2)] ^ M[at(11, a3)];
        tmp[b + 3] = M[at(11, a0)] ^ M[at(13, a1)] ^ M[at(9, a2)] ^ M[at(14, a3)];
      }
    }
    s.set(tmp);
  }
  for (let i = 0; i < 16; i++) out[oo + i] = s[i];
  return out;
}

/* ---------------- PKCS#7 ---------------- */
export function pkcs7Pad(bytes, block = 16) {
  const pad = block - (bytes.length % block);
  const out = new Uint8Array(bytes.length + pad);
  out.set(bytes);
  out.fill(pad, bytes.length);
  return out;
}

/** 去填充：填充非法时原样返回（哥斯拉回包有时不带填充） */
export function pkcs7Unpad(bytes) {
  const n = bytes.length;
  if (!n) return bytes;
  const pad = bytes[n - 1];
  if (pad === 0 || pad > 16 || pad > n) return bytes;
  for (let i = n - pad; i < n; i++) if (bytes[i] !== pad) return bytes;
  return bytes.subarray(0, n - pad);
}

/* ---------------- 工作模式 ---------------- */
export function ecbDecrypt(key, data) {
  const ks = expandKey(key);
  const n = data.length - (data.length % 16);
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 16) decryptBlock(ks, data, i, out, i);
  return out;
}

export function ecbEncrypt(key, data) {
  const ks = expandKey(key);
  const src = pkcs7Pad(data);
  const out = new Uint8Array(src.length);
  for (let i = 0; i < src.length; i += 16) encryptBlock(ks, src, i, out, i);
  return out;
}

export function cbcDecrypt(key, iv, data) {
  const ks = expandKey(key);
  const n = data.length - (data.length % 16);
  const out = new Uint8Array(n);
  let prev = Uint8Array.from(iv);
  const blk = new Uint8Array(16);
  for (let i = 0; i < n; i += 16) {
    blk.set(data.subarray(i, i + 16));
    decryptBlock(ks, blk, 0, out, i);
    for (let j = 0; j < 16; j++) out[i + j] ^= prev[j];
    prev = Uint8Array.from(blk);
  }
  return out;
}

export function cbcEncrypt(key, iv, data) {
  const ks = expandKey(key);
  const src = pkcs7Pad(data);
  const out = new Uint8Array(src.length);
  let prev = Uint8Array.from(iv);
  const blk = new Uint8Array(16);
  for (let i = 0; i < src.length; i += 16) {
    for (let j = 0; j < 16; j++) blk[j] = src[i + j] ^ prev[j];
    encryptBlock(ks, blk, 0, out, i);
    prev = out.subarray(i, i + 16);
  }
  return out;
}
