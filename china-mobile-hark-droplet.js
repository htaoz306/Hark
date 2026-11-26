/*
 * 中国移动小组件（Egern 版，单文件三模式）· Hark 改版 v25 水滴版（20261126-2）
 * 三颗水滴（话费 / 流量 / 语音）+ 顶部中国移动 / 5G；水位 = 剩余占比。
 *
 * 一个脚本，按 Egern 注入的 ctx 自动分模式：
 *   1. generic（ctx.widgetFamily）→ iOS 小组件
 *   2. http_request  → 登录捕获：在「中国移动」App 用短信验证码登录一次，存下加密参数 / x-qen / Cookie
 *   3. http_response → Cookie 刷新：从登录响应抓 Set-Cookie
 *   4. schedule（ctx.cron）→ 会话保活（按 CM_KEEPALIVE_INTERVAL 自行节流）
 *
 * 环境变量（模块设置页 env_schema 自动生成开关；模块级 env 优先级最高）：
 *   CM_PHONENUMBER          移动手机号（必填，11 位）
 *   CM_SHOW_USED_FLOW       'true' 流量水滴显示已用（水位仍是剩余占比）
 *   CM_TITLE                小组件标题，默认 "中国移动"
 *   CM_LOW_FEE              话费低于此值（元）标红，默认 10
 *   CM_FEE_FULL             话费水滴“满格”对应的金额（元），默认 100（话费接口不返回总额，水位只是示意）
 *   CM_REFRESH_MINUTES      小组件建议刷新间隔（分钟），默认 30
 *   CM_KEEPALIVE_INTERVAL   保活最小间隔（分钟），默认 30；0 = 关闭保活。小组件刚查过也算一次
 *   CM_CAPTURE / CM_CAPTURE_NOTIFY  抓取开关 / 每次抓取都通知
 *   CM_NTFY_URL             （可选，默认空=关闭）远程诊断推送地址，必须是你自己的私有 ntfy 主题，
 *                           如 https://ntfy.sh/<很长的随机串>。只发阶段/错误码/登录时长，不发号码、Cookie、参数
 *   CM_DEBUG                'true' 小组件底部显示调试信息 + 脚本日志更详细
 *
 * 数据来源：app.10086.cn biz-orange  BN/realFeeQuery/getRealFee、BH/newPlanRemainQry/getNewPlanRemainQry
 * 加解密逆向自 ChinaTelecomOperators/ChinaMobile 的 10086.js（自研 MD5 + AES-128-CBC，已与 node:crypto 交叉验证）
 */

'use strict';

const CM_VERSION = '20261126-2';

/* ==================== 加解密（自研 MD5 + AES-128-CBC，与 node:crypto 交叉验证一致，勿改） ==================== */
/* 仅实现 AES-128（密钥 / IV 均为 16 字节 UTF-8），CBC + PKCS7 */

/* ---------- UTF-8 / hex / base64 ---------- */

function utf8Bytes(str) {
  const out = [];
  for (let i = 0; i < str.length; i++) {
    let c = str.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
      const lo = str.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) {
        c = 0x10000 + ((c - 0xd800) << 10) + (lo - 0xdc00);
        i++;
      }
    }
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
  }
  return out;
}

function utf8String(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length;) {
    const b = bytes[i];
    if (b < 0x80) { s += String.fromCharCode(b); i++; }
    else if ((b & 0xe0) === 0xc0) { s += String.fromCharCode(((b & 0x1f) << 6) | (bytes[i + 1] & 0x3f)); i += 2; }
    else if ((b & 0xf0) === 0xe0) { s += String.fromCharCode(((b & 0x0f) << 12) | ((bytes[i + 1] & 0x3f) << 6) | (bytes[i + 2] & 0x3f)); i += 3; }
    else {
      const c = ((b & 0x07) << 18) | ((bytes[i + 1] & 0x3f) << 12) | ((bytes[i + 2] & 0x3f) << 6) | (bytes[i + 3] & 0x3f);
      const v = c - 0x10000;
      s += String.fromCharCode(0xd800 + (v >> 10), 0xdc00 + (v & 0x3ff));
      i += 4;
    }
  }
  return s;
}

function bytesToHex(bytes) {
  return bytes.map((b) => ('0' + (b & 0xff).toString(16)).slice(-2)).join('');
}

const B64MAP = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
function base64Encode(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i], b1 = i + 1 < bytes.length ? bytes[i + 1] : 0, b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const n = (b0 << 16) | (b1 << 8) | b2;
    s += B64MAP[(n >> 18) & 63] + B64MAP[(n >> 12) & 63] + (i + 1 < bytes.length ? B64MAP[(n >> 6) & 63] : '=') + (i + 2 < bytes.length ? B64MAP[n & 63] : '=');
  }
  return s;
}

/* ---------- MD5 ---------- */

function md5Hex(str) {
  const msg = utf8Bytes(str);
  const bitLen = msg.length * 8;
  msg.push(0x80);
  while (msg.length % 64 !== 56) msg.push(0);
  for (let i = 0; i < 8; i++) msg.push((bitLen / Math.pow(2, i * 8)) & 0xff);

  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const S = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
             5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
             4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
             6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
  const K = [];
  for (let i = 0; i < 64; i++) K.push(Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0);

  const add = (x, y) => (x + y) >>> 0;
  const rol = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;

  for (let off = 0; off < msg.length; off += 64) {
    const M = [];
    for (let i = 0; i < 16; i++) {
      M.push((msg[off + i * 4] | (msg[off + i * 4 + 1] << 8) | (msg[off + i * 4 + 2] << 16) | (msg[off + i * 4 + 3] << 24)) >>> 0);
    }
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      F = add(add(add(F, A), K[i]), M[g]);
      A = D; D = C; C = B;
      B = add(B, rol(F, S[i]));
    }
    a0 = add(a0, A); b0 = add(b0, B); c0 = add(c0, C); d0 = add(d0, D);
  }
  const le = (x) => [x & 0xff, (x >> 8) & 0xff, (x >> 16) & 0xff, (x >> 24) & 0xff];
  return bytesToHex([].concat(le(a0), le(b0), le(c0), le(d0)));
}

/* ---------- AES-128 ---------- */

const AES_SBOX = [
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16];
const AES_INV_SBOX = new Array(256);
for (let i = 0; i < 256; i++) AES_INV_SBOX[AES_SBOX[i]] = i;
const AES_RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36];

function aesKeyExpand(keyBytes) {
  const Nk = 4, Nb = 4, Nr = 10;
  const W = new Array(4 * (Nr + 1));
  for (let i = 0; i < Nk; i++) {
    W[i] = (keyBytes[4*i] << 24) | (keyBytes[4*i+1] << 16) | (keyBytes[4*i+2] << 8) | keyBytes[4*i+3];
  }
  for (let i = Nk; i < 4 * (Nr + 1); i++) {
    let t = W[i - 1];
    if (i % Nk === 0) {
      t = ((AES_SBOX[(t >> 16) & 0xff] << 24) | (AES_SBOX[(t >> 8) & 0xff] << 16) | (AES_SBOX[t & 0xff] << 8) | AES_SBOX[(t >> 24) & 0xff]) ^ (AES_RCON[i / Nk - 1] << 24);
    }
    W[i] = (W[i - Nk] ^ t) >>> 0;
  }
  return W;
}

function gmul(a, b) {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}

function aesAddRoundKey(s, W, round) {
  for (let c = 0; c < 4; c++) {
    const w = W[round * 4 + c];
    s[c*4+0] ^= (w >>> 24) & 0xff;
    s[c*4+1] ^= (w >>> 16) & 0xff;
    s[c*4+2] ^= (w >>> 8) & 0xff;
    s[c*4+3] ^= w & 0xff;
  }
}
function aesSubBytes(s, inv) {
  const box = inv ? AES_INV_SBOX : AES_SBOX;
  for (let i = 0; i < 16; i++) s[i] = box[s[i]];
}
function aesShiftRows(s, inv) {
  // state 按列存放: s[c*4+r]
  const t = s.slice();
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
      const shift = inv ? (4 - r) % 4 : r;
      s[c*4+r] = t[((c + shift) % 4)*4+r];
    }
  }
}
function aesMixColumns(s, inv) {
  for (let c = 0; c < 4; c++) {
    const a = [s[c*4], s[c*4+1], s[c*4+2], s[c*4+3]];
    let b;
    if (!inv) {
      b = [gmul(a[0],2)^gmul(a[1],3)^a[2]^a[3],
            a[0]^gmul(a[1],2)^gmul(a[2],3)^a[3],
            a[0]^a[1]^gmul(a[2],2)^gmul(a[3],3),
            gmul(a[0],3)^a[1]^a[2]^gmul(a[3],2)];
    } else {
      b = [gmul(a[0],14)^gmul(a[1],11)^gmul(a[2],13)^gmul(a[3],9),
            gmul(a[0],9)^gmul(a[1],14)^gmul(a[2],11)^gmul(a[3],13),
            gmul(a[0],13)^gmul(a[1],9)^gmul(a[2],14)^gmul(a[3],11),
            gmul(a[0],11)^gmul(a[1],13)^gmul(a[2],9)^gmul(a[3],14)];
    }
    for (let r = 0; r < 4; r++) s[c*4+r] = b[r];
  }
}

function aesEncryptBlock(block16, W) {
  const s = block16.slice();
  aesAddRoundKey(s, W, 0);
  for (let r = 1; r < 10; r++) {
    aesSubBytes(s, false); aesShiftRows(s, false); aesMixColumns(s, false); aesAddRoundKey(s, W, r);
  }
  aesSubBytes(s, false); aesShiftRows(s, false); aesAddRoundKey(s, W, 10);
  return s;
}

function aesDecryptBlock(block16, W) {
  const s = block16.slice();
  aesAddRoundKey(s, W, 10);
  for (let r = 9; r >= 1; r--) {
    aesShiftRows(s, true); aesSubBytes(s, true); aesAddRoundKey(s, W, r); aesMixColumns(s, true);
  }
  aesShiftRows(s, true); aesSubBytes(s, true); aesAddRoundKey(s, W, 0);
  return s;
}

/* AES-128-CBC，key/iv 为字符串（按 UTF-8 取 16 字节） */
function aesCbcEncrypt(plainStr, keyStr, ivStr) {
  const key = utf8Bytes(keyStr).slice(0, 16);
  const iv = utf8Bytes(ivStr).slice(0, 16);
  let data = utf8Bytes(plainStr);
  const pad = 16 - (data.length % 16);
  for (let i = 0; i < pad; i++) data.push(pad);
  const W = aesKeyExpand(key);
  let prev = iv;
  const out = [];
  for (let off = 0; off < data.length; off += 16) {
    const block = [];
    for (let i = 0; i < 16; i++) block.push(data[off + i] ^ prev[i]);
    const enc = aesEncryptBlock(block, W);
    out.push(...enc);
    prev = enc;
  }
  return out;
}

function aesCbcDecrypt(cipherBytes, keyStr, ivStr) {
  if (!cipherBytes.length || cipherBytes.length % 16 !== 0) throw new Error('bad cipher length');
  const key = utf8Bytes(keyStr).slice(0, 16);
  const iv = utf8Bytes(ivStr).slice(0, 16);
  const W = aesKeyExpand(key);
  let prev = iv;
  const out = [];
  for (let off = 0; off < cipherBytes.length; off += 16) {
    const block = cipherBytes.slice(off, off + 16);
    const dec = aesDecryptBlock(block, W);
    for (let i = 0; i < 16; i++) out.push(dec[i] ^ prev[i]);
    prev = block;
  }
  const pad = out[out.length - 1];
  if (!(pad >= 1 && pad <= 16)) throw new Error('bad padding');
  for (let i = 0; i < pad; i++) {
    if (out[out.length - 1 - i] !== pad) throw new Error('bad padding');
  }
  return out.slice(0, out.length - pad);
}

/* 对外接口：与原脚本语义一致（key/iv 作 UTF-8，输出 base64） */
function cmEncrypt(plainStr, keyStr, ivStr) {
  return base64Encode(aesCbcEncrypt(plainStr, keyStr, ivStr || '9791027341711819'));
}

function cmDecrypt(b64Str, keyStr, ivStr) {
  const raw = String(b64Str).replace(/[^A-Za-z0-9+/=]/g, '');
  const bytes = [];
  for (let i = 0; i < raw.length; i += 4) {
    const c = [0,1,2,3].map((k) => (raw[i+k] === '=' || !raw[i+k] ? 0 : B64MAP.indexOf(raw[i+k])));
    const n = (c[0] << 18) | (c[1] << 12) | (c[2] << 6) | c[3];
    bytes.push((n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
  }
  const padCount = (raw.match(/=+$/) || [''])[0].length;
  const trimmed = bytes.slice(0, bytes.length - padCount);
  return utf8String(aesCbcDecrypt(trimmed, keyStr, ivStr || '9791027341711819'));
}

function cmMd5(str) { return md5Hex(str); }


/* ==================== 常量（逆向所得） ==================== */

// 捕获参数的解密密钥（按 x-qen 选择）
const REQ_KEY = { '2': 'bAIgvwAuA4tbDr9d', '12': 'V0dSUFZtS1NWRnJa', '14': 'tVkdaRWRY0ZkV1Vr' };
const REQ_IV  = { '2': '9791027341711819', '12': 'UkdWMVpWTVVWaGVq', '14': 'VjFSQ1ZtVkQxRTlQ' };
// 查询请求/响应的加解密（x-qen 固定为 '1'）
const REQ1_KEY = 'foorettD7vcBawt3';
// autoLogin 换会话用的 x-token 密钥：登录接口与查询接口不同（查询用 REQ1_KEY）
const TOK_KEY = 'bAIgvwAuA4tbDr9d';
const RESP1_KEY = 'UVic06tpXgMNiApm';
const RESP2_KEY = 'GS7VelkJl5IT1uwQ';
const RESP14_KEY = 'RYV0hCV1lV25KYVJ';
const RESP14_IV = 'VjFSQ1ZtVkQxRTlQ';
const DEFAULT_IV = '9791027341711819';

const PATH_FEE = '/biz-orange/BN/realFeeQuery/getRealFee';
const PATH_PLAN = '/biz-orange/BH/newPlanRemainQry/getNewPlanRemainQry';
const UA_WAP = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_3_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148/wkwebview leadeon/9.2.5/CMCCIT';

const STORE = {
  paramsEnc: 'cm_params_enc',       // 捕获的 autoLogin 加密请求体
  xqen: 'cm_x_qen',                 // 捕获的 x-qen（'2'/'12'/'14'）
  loginUrl: 'cm_login_url',         // 捕获的 autoLogin URL
  cookie: 'cm_cookie',              // Cookie / Set-Cookie
  loginHeaders: 'cm_login_headers', // 捕获的 autoLogin 请求头（用于自动续期）
  refreshTs: 'cm_refresh_ts',       // 上次尝试自动续期时间
  loginTs: 'cm_login_ts',
  datasource: 'cm_datasource',      // 上次成功的数据（缓存）
  planDebug: 'cm_plan_debug',
  lastQueryTs: 'cm_last_query_ts',  // 上次真正去请求移动接口的时间（小组件 + 保活共用，用于节流）
  lastOkTs: 'cm_last_ok_ts',
};

/* ==================== 小工具 ==================== */

function envOf(ctx) { return (ctx && ctx.env) || {}; }
function envBool(ctx, k, def) {
  const v = String(envOf(ctx)[k] == null ? '' : envOf(ctx)[k]).trim().toLowerCase();
  if (v === 'true' || v === '1' || v === 'yes') return true;
  if (v === 'false' || v === '0' || v === 'no') return false;
  return !!def;
}
function envNum(ctx, k, def, min, max) {
  const raw = envOf(ctx)[k];
  const n = parseFloat(raw);
  if (raw == null || String(raw).trim() === '' || !Number.isFinite(n)) return def;
  return Math.max(min, Math.min(max, n));
}

function sGet(ctx, k) { try { const v = ctx.storage.get(k); return v == null ? '' : String(v); } catch (e) { return ''; } }
function sSet(ctx, k, v) { try { ctx.storage.set(k, String(v)); } catch (e) {} }
function sGetJSON(ctx, k) { try { return ctx.storage.getJSON(k); } catch (e) { return null; } }
function sSetJSON(ctx, k, v) { try { ctx.storage.setJSON(k, v); } catch (e) {} }
function sInt(ctx, k) { const n = parseInt(sGet(ctx, k) || '0', 10); return Number.isFinite(n) ? n : 0; }

function pad2(n) { return n < 10 ? `0${n}` : `${n}`; }

// 今天只显示 HH:mm，其他日子显示 MM-DD HH:mm
function fmtTime(ts) {
  const d = new Date(ts);
  if (!Number.isFinite(d.getTime())) return '--';
  const now = new Date();
  const hm = `${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  const sameDay = d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate();
  return sameDay ? hm : `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${hm}`;
}

function getHeader(headers, name) {
  if (!headers) return '';
  if (typeof headers.get === 'function') {
    try {
      const v = headers.get(name);
      if (v) return Array.isArray(v) ? v.join(', ') : String(v);
    } catch (e) { /* ignore */ }
  }
  const want = String(name).toLowerCase();
  try {
    for (const k of Object.keys(headers)) {
      if (String(k).toLowerCase() === want) {
        const v = headers[k];
        return Array.isArray(v) ? v.join(', ') : (v == null ? '' : String(v));
      }
    }
  } catch (e) {}
  return '';
}

// Headers 对象 / 普通对象 → 普通对象
function headersToObject(headers) {
  const out = {};
  if (!headers) return out;
  try {
    if (typeof headers.forEach === 'function' && typeof headers.get === 'function' && !Array.isArray(headers)) {
      headers.forEach((v, k) => { out[k] = Array.isArray(v) ? v.join(', ') : String(v); });
      if (Object.keys(out).length) return out;
    }
  } catch (e) {}
  try {
    if (typeof headers.entries === 'function') {
      for (const [k, v] of headers.entries()) out[k] = Array.isArray(v) ? v.join(', ') : String(v);
      if (Object.keys(out).length) return out;
    }
  } catch (e) {}
  try {
    for (const k of Object.keys(headers)) {
      const v = headers[k];
      if (typeof v === 'function') continue;
      out[k] = Array.isArray(v) ? v.join(', ') : String(v);
    }
  } catch (e) {}
  return out;
}

function jsessionOf(cookie) {
  const m = String(cookie || '').match(/JSESSIONID=([^;,\s]+)/i);
  return m ? m[1] : 'null';
}

function randomDigits(n) {
  let s = '';
  for (let i = 0; i < n; i++) s += Math.floor(Math.random() * 10);
  return s;
}

function errMsg(e) { return String((e && e.message) || e || '').slice(0, 120); }

function stageErr(stage, msg) { const e = new Error(msg); e.stage = stage; return e; }

function dlog(ctx, msg, verboseOnly) {
  if (verboseOnly && !envBool(ctx, 'CM_DEBUG', false)) return;
  try { if (typeof console !== 'undefined' && console.log) console.log(`[CM] ${msg}`); } catch (e) {}
}

/* ---------- 带总时限的 HTTP：保证脚本在 Egern 的 timeout 之前一定返回 ---------- */

const RUN = { deadline: 0 };
function setBudget(ms) { RUN.deadline = Date.now() + ms; }
function remaining() { return RUN.deadline ? RUN.deadline - Date.now() : 60000; }

async function httpPost(ctx, url, opts, maxMs) {
  const left = remaining() - 800;
  const tmo = Math.min(maxMs || 12000, left);
  if (tmo < 1500) throw stageErr('timeout', '时间不够，跳过请求');
  const p = ctx.http.post(url, Object.assign({}, opts, { timeout: Math.round(tmo) }));
  if (typeof setTimeout !== 'function') return p;
  let timer;
  const guard = new Promise((_, rej) => { timer = setTimeout(() => rej(stageErr('network', '请求超时')), tmo + 500); });
  try { return await Promise.race([p, guard]); } finally { try { clearTimeout(timer); } catch (e) {} }
}

async function readText(resp) {
  if (!resp) return '';
  if (typeof resp.text === 'function') return String(await resp.text());
  return resp.body == null ? '' : String(resp.body);
}

/* ==================== 捕获 ==================== */

function isAutoLogin(url) {
  // 新主机 10086.online-cmcc.cn：只认登录/会话刷新路径（整站放行会被 queryCardInfo 等普通查询覆盖模板）
  if (/^https?:\/\/10086\.online-cmcc\.cn/i.test(url)) return /(autoLogin|refreshSession|\/login)/i.test(url.replace(/\?.*$/, ''));
  // 老主机：autoLogin（登录）与 refreshSession（会话刷新，App 自动调用）
  return /^https?:\/\/client\.app\.coc\.10086\.cn/i.test(url) &&
    /\/biz-orange\/[A-Z]{2}\/.*(autoLogin|refreshSession)/.test(url.replace(/\?.*$/, ''));
}

// http_request：在 App 登录时抓加密参数。
// 原则：绝不阻塞 App 的请求——不在这里发任何网络请求；任何异常都放行原请求。
async function handleCapture(ctx) {
  const req = ctx.request || {};
  const url = String(req.url || '');
  if (!isAutoLogin(url)) return undefined; // 非登录请求：不读 body、直接放行
  const headers = req.headers || {};
  const xqen = String(getHeader(headers, 'x-qen') || '').trim();
  dlog(ctx, `REQ ${req.method || ''} ${url.replace(/\?.*$/, '').slice(0, 160)} x-qen=${xqen || '-'}`);
  if (!REQ_KEY[xqen]) {
    dlog(ctx, `跳过：x-qen=${xqen || '(空)'} 不在 {2,12,14}`);
    return undefined;
  }

  // 读 body：先试兼容层的全局 $request.body（字符串，不消耗流），再用 ctx.request.text()
  let body = '';
  let consumed = false;
  try {
    if (typeof $request !== 'undefined' && $request && typeof $request.body === 'string') body = $request.body;
  } catch (e) {}
  if (!body) {
    if (typeof req.body === 'string') body = req.body;
    else if (typeof req.text === 'function') {
      try { body = String(await req.text()); consumed = true; } catch (e) { body = ''; }
    }
  }
  // body 流只能读一次：读过就把原文原样交回，确保 App 的请求不受影响
  const passthrough = consumed ? { body } : undefined;
  if (!body || body.length < 16) return passthrough;

  try {
    // 先验证能解密，防存坏数据；x-qen 指示的优先，不行就把所有已知组合试一遍
    let plain = null, usedQen = null;
    const tryOrder = [xqen, '2', '12', '14'].filter((v, i, a) => REQ_KEY[v] && a.indexOf(v) === i);
    for (const q of tryOrder) {
      try {
        const p = cmDecrypt(body.trim(), REQ_KEY[q], REQ_IV[q]);
        JSON.parse(p);
        plain = p; usedQen = q; break;
      } catch (e) { /* 换下一个组合 */ }
    }
    if (!plain) {
      dlog(ctx, `解密失败（已试 ${tryOrder.join(',')}），跳过`);
      return passthrough;
    }
    dlog(ctx, `解密OK（x-qen=${usedQen}）`);

    const prevEnc = sGet(ctx, STORE.paramsEnc);
    const changed = prevEnc !== body;
    const wasExpired = (sGet(ctx, 'cm_expire_notify') || '0') !== '0';
    const shouldNotify = !prevEnc || wasExpired || envBool(ctx, 'CM_CAPTURE_NOTIFY', false);
    sSet(ctx, STORE.paramsEnc, body);
    sSet(ctx, STORE.xqen, usedQen);
    sSet(ctx, STORE.loginUrl, url);
    const cookie = String(getHeader(headers, 'cookie') || '').trim();
    if (cookie) sSet(ctx, STORE.cookie, cookie);
    // 记下登录请求头，登录过期时用来自动重放续期
    const keep = {};
    const src = headersToObject(headers);
    for (const k of Object.keys(src)) {
      if (/^(cookie|content-length|connection|accept-encoding|host)$/i.test(k)) continue;
      keep[k] = src[k];
    }
    sSetJSON(ctx, STORE.loginHeaders, keep);

    if (changed) {
      sSet(ctx, STORE.loginTs, Date.now());
      sSet(ctx, 'cm_expire_fails', '0');
      sSet(ctx, STORE.refreshTs, '0');
      if (shouldNotify) {
        try { ctx.notify({ title: '中国移动', body: wasExpired ? '登录已恢复，小组件将自动更新' : '登录参数捕获成功，小组件将自动更新', sound: false }); } catch (e) {}
      }
      if (wasExpired) sSet(ctx, 'cm_expire_notify', '0');
    }
  } catch (e) {
    dlog(ctx, `捕获异常（已放行原请求）: ${errMsg(e)}`);
  }
  return passthrough;
}

// http_response：从登录响应里抓 Set-Cookie（保鲜）。只读响应头，不改响应。
async function handleRespCapture(ctx) {
  try {
    const req = ctx.request || {};
    const resp = ctx.response || {};
    const url = String(req.url || resp.url || '');
    if (!isAutoLogin(url)) return undefined;
    let setCookie = String(getHeader(resp.headers, 'set-cookie') || '').trim();
    if (!setCookie) {
      try {
        if (typeof $response !== 'undefined' && $response && $response.headers) setCookie = String(getHeader($response.headers, 'set-cookie') || '').trim();
      } catch (e) {}
    }
    if (setCookie && /JSESSIONID=/i.test(setCookie) && sGet(ctx, STORE.cookie) !== setCookie) {
      sSet(ctx, STORE.cookie, setCookie);
      dlog(ctx, '已更新 Cookie（来自登录响应）', true);
    }
  } catch (e) {
    dlog(ctx, `Cookie 捕获异常（已放行）: ${errMsg(e)}`);
  }
  return undefined;
}

/* ==================== 数据层 ==================== */

// 手机号：优先读 Env，Env 为空时用本地备份；Env 里填了就备份到本地（保活脚本可不填）
function getPhone(ctx) {
  const fromEnv = String(envOf(ctx).CM_PHONENUMBER || '').replace(/\s|-/g, '');
  if (/^\d{11}$/.test(fromEnv)) {
    if (sGet(ctx, 'cm_phone_backup') !== fromEnv) sSet(ctx, 'cm_phone_backup', fromEnv);
    return fromEnv;
  }
  const bak = sGet(ctx, 'cm_phone_backup').trim();
  return /^\d{11}$/.test(bak) ? bak : '';
}

function decryptParams(ctx) {
  const enc = sGet(ctx, STORE.paramsEnc);
  const xqen = sGet(ctx, STORE.xqen).trim();
  if (!enc || !REQ_KEY[xqen]) throw stageErr('capture', 'no-params');
  try {
    return JSON.parse(cmDecrypt(enc, REQ_KEY[xqen], REQ_IV[xqen]));
  } catch (e) {
    throw stageErr('capture', 'params-undecodable');
  }
}

function buildQuery(ctx, params, kind) {
  const phone = getPhone(ctx);
  if (!/^\d{11}$/.test(phone)) throw stageErr('phone', 'no-phone');
  const cookie = sGet(ctx, STORE.cookie);
  const ts = Date.now();
  const nonce = randomDigits(8);
  const pathname = kind === 'fee' ? PATH_FEE : PATH_PLAN;

  // 明文正文：捕获参数 + 手机号 + cookie（与原版 10086.js 协议一致）
  const bodyObj = Object.assign({}, params, { reqBody: { cellNum: phone }, t: cookie });
  if (kind === 'fee') bodyObj.nt = '5';
  const encBody = cmEncrypt(JSON.stringify(bodyObj), REQ1_KEY, DEFAULT_IV);

  // x-token：AES(xk_pathname_ts_nonce)；x-sign：MD5(x-token_ts_nonce_jsessionid)
  const xk = params.xk || '';
  const tokenEnc = cmEncrypt(`${xk}_${pathname}_${ts}_${nonce}`, REQ1_KEY, DEFAULT_IV);
  const xsign = cmMd5(`${tokenEnc}_${ts}_${nonce}_${jsessionOf(cookie)}`);

  const headers = {
    'Host': 'app.10086.cn',
    'x-qen': '1',
    'Content-Type': 'application/x-www-form-urlencoded',
    'Accept': 'application/json',
    'x-sign': xsign,
    'x-nonce': nonce,
    'x-token': tokenEnc,
    'Sec-Fetch-Mode': 'cors',
    'Sec-Fetch-Dest': 'empty',
    'Origin': 'https://h.app.coc.10086.cn',
    'User-Agent': UA_WAP,
    'x-time': String(ts),
  };
  return {
    url: `https://app.10086.cn${pathname}?` + encodeURI(cookie),
    headers,
    body: encBody,
  };
}

// 从任意响应里收 Set-Cookie，滚动保持会话
function absorbSetCookie(ctx, headers) {
  const sc = String(getHeader(headers, 'set-cookie') || '').trim();
  if (sc && /JSESSIONID=/i.test(sc) && sGet(ctx, STORE.cookie) !== sc) {
    sSet(ctx, STORE.cookie, sc);
    return true;
  }
  return false;
}

// 按 x-pen 解开响应正文
function decodeResp(text, xpen) {
  if (xpen === '1') return JSON.parse(cmDecrypt(JSON.parse(text).body, RESP1_KEY, DEFAULT_IV));
  if (xpen === '2') return JSON.parse(cmDecrypt(text, RESP2_KEY, DEFAULT_IV));
  if (xpen === '14') return JSON.parse(cmDecrypt(text, RESP14_KEY, RESP14_IV));
  return JSON.parse(text);
}

function retOf(d) {
  return {
    rc: String((d && (d.retCode || (d.body && d.body.retCode))) || ''),
    rd: String((d && (d.retDesc || (d.body && d.body.retDesc))) || '').slice(0, 40),
  };
}

/* ---------- 远程诊断：默认关闭，仅在用户自己填了私有 CM_NTFY_URL 时发送 ---------- */
let CM_DIAG = {};
async function cmReport(ctx, obj) {
  try {
    const target = String(envOf(ctx).CM_NTFY_URL || '').trim();
    if (!/^https:\/\/[^\s/]+\/[A-Za-z0-9_-]{16,}$/.test(target)) return; // 未配置或主题太短（易被猜中）→ 不发
    const loginTs = sInt(ctx, STORE.loginTs);
    // 只发：版本、时间、成败、阶段、错误码、登录时长、续期尝试结果。不含号码 / Cookie / 参数 / 响应正文
    const renew = CM_DIAG.renew ? {
      proactive: CM_DIAG.renew.proactive, ok: CM_DIAG.renew.ok,
      tries: (CM_DIAG.renew.tries || []).map((t) => ({ v: t.v, http: t.http, rc: t.rc, err: t.err ? 'error' : undefined })),
    } : undefined;
    const body = {
      v: CM_VERSION, at: fmtTime(Date.now()), ok: !!obj.ok, stage: obj.stage || '', err: String(obj.err || '').replace(/\d{6,}/g, '#').slice(0, 60),
      fails: obj.fails || 0, loginAgeH: loginTs ? +((Date.now() - loginTs) / 3600000).toFixed(1) : null, renew,
    };
    await httpPost(ctx, target, { body: JSON.stringify(body), headers: { 'Content-Type': 'application/json', 'Title': 'CM widget diag' } }, 6000);
  } catch (e) {}
}

// 给重放的 autoLogin 重新签名：x-sign 绑定时间戳，原样重放会被拒（950102 x-sign 错误）
// autoLogin 的 x-token 用 TOK_KEY 加密（不是查询接口的 REQ1_KEY），否则 950202。
function resignHeaders(headers, url, xk, jsid) {
  const ts = Date.now();
  const nonce = randomDigits(8);
  const pathname = String(url).replace(/^https?:\/\/[^/]+/, '').replace(/\?.*$/, '');
  const out = {};
  for (const k of Object.keys(headers)) {
    if (/^(x-sign|x-nonce|x-time|x-token)$/i.test(k)) continue;
    out[k] = headers[k];
  }
  const tokenEnc = cmEncrypt(`${xk}_${pathname}_${ts}_${nonce}`, TOK_KEY, DEFAULT_IV);
  out['x-token'] = tokenEnc;
  out['x-nonce'] = nonce;
  out['x-time'] = String(ts);
  out['x-sign'] = cmMd5(`${tokenEnc}_${ts}_${nonce}_${jsid}`);
  return out;
}

function renewOk(rc, got) {
  return got || rc === '0' || rc === '000000' || rc === '200';
}

// 登录过期时：重放捕获到的 autoLogin 请求换新 Cookie（5 分钟内最多一次）
// 先重新签名；签名仍错就换 jsessionid=null、再换用当前 Cookie 重加密正文，最多试 3 种
async function autoRefreshSession(ctx, proactive) {
  const url = sGet(ctx, STORE.loginUrl);
  const body = sGet(ctx, STORE.paramsEnc);
  if (!url || !body) return false;
  if (remaining() < 6000) return false; // 剩余时间不够，留给缓存回退
  const last = sInt(ctx, STORE.refreshTs);
  if (Date.now() - last < 5 * 60 * 1000) return false;
  sSet(ctx, STORE.refreshTs, Date.now());
  const base = Object.assign({}, sGetJSON(ctx, STORE.loginHeaders) || {});
  const has = (re) => Object.keys(base).some((k) => re.test(k));
  if (!has(/^x-qen$/i)) base['x-qen'] = sGet(ctx, STORE.xqen) || '2';
  if (!has(/^content-type$/i)) base['Content-Type'] = 'application/json';
  if (!has(/^user-agent$/i)) base['User-Agent'] = UA_WAP;
  const oldCookie = sGet(ctx, STORE.cookie);
  if (oldCookie) base['Cookie'] = oldCookie;
  const jsid = jsessionOf(oldCookie);
  let params = {};
  try { params = decryptParams(ctx); } catch (e) {}
  const xk = params.xk || '';
  const xqen = (sGet(ctx, STORE.xqen) || '2').trim();
  const variants = [
    { n: 'sign', b: body, j: jsid },
    { n: 'nulljs', b: body, j: 'null' },
  ];
  if (oldCookie && REQ_KEY[xqen] && Object.keys(params).length) {
    try {
      const nb = cmEncrypt(JSON.stringify(Object.assign({}, params, { t: oldCookie })), REQ_KEY[xqen], REQ_IV[xqen]);
      variants.push({ n: 'rebody', b: nb, j: jsid });
    } catch (e) {}
  }
  const tries = [];
  for (const v of variants) {
    if (remaining() < 4000) break;
    try {
      const headers = resignHeaders(base, url, xk, v.j);
      const resp = await httpPost(ctx, url, { headers, body: v.b }, 10000);
      const got = !!resp && absorbSetCookie(ctx, resp.headers);
      let rc = '', rd = '';
      try {
        const text = await readText(resp);
        const r = retOf(decodeResp(text, String(getHeader(resp.headers, 'x-pen') || '').trim()));
        rc = r.rc; rd = r.rd;
      } catch (e) { rc = 'undecodable'; }
      tries.push({ v: v.n, http: resp ? resp.status : 0, cookie: got, rc });
      dlog(ctx, `自动续期[${v.n}] HTTP=${resp ? resp.status : 'no-resp'} 新Cookie=${got} ret=${rc}`);
      if (resp && resp.status === 200 && renewOk(rc, got)) {
        sSet(ctx, 'cm_renew_ok_ts', Date.now());
        sSet(ctx, 'cm_renew_variant', v.n);
        CM_DIAG.renew = { proactive: !!proactive, ok: true, tries };
        return true;
      }
      // 签名以外的错误（如未登录）换写法也没用，直接停
      if (rc && rc !== '950102' && rc !== '950202' && rc !== '-9999' && rc !== 'undecodable' && !/sign|token|\u89e3\u5bc6/i.test(rd)) break;
    } catch (e) {
      tries.push({ v: v.n, err: errMsg(e).slice(0, 40) });
    }
  }
  CM_DIAG.renew = { proactive: !!proactive, ok: false, tries };
  return false;
}

// 会话还有效时也定期续期（距上次成功续期 / 登录超 8 小时），赶在服务端时效到期前刷新
async function maybeProactiveRenew(ctx) {
  const since = Date.now() - Math.max(sInt(ctx, 'cm_renew_ok_ts'), sInt(ctx, STORE.loginTs));
  if (since < 8 * 3600 * 1000) return;
  await autoRefreshSession(ctx, true);
}

async function queryKind(ctx, kind) {
  const params = decryptParams(ctx);
  const q = buildQuery(ctx, params, kind);
  let resp;
  try {
    resp = await httpPost(ctx, q.url, { headers: q.headers, body: q.body }, 10000);
  } catch (e) {
    throw e && e.stage ? e : stageErr('network', errMsg(e) || 'network');
  }
  if (!resp || resp.status !== 200) throw stageErr('network', `HTTP ${resp ? resp.status : 'no-response'}`);
  absorbSetCookie(ctx, resp.headers);
  const text = await readText(resp);
  const xpen = String(getHeader(resp.headers, 'x-pen') || '').trim();
  let data;
  try {
    data = decodeResp(text, xpen);
  } catch (e) {
    throw stageErr('decrypt', 'decrypt-failed');
  }
  // 调试：记下解密后数据的顶层结构（只记字段名，不记值）
  if (kind === 'plan' && envBool(ctx, 'CM_DEBUG', false)) {
    try {
      const keys = data && typeof data === 'object' ? Object.keys(data).join(',') : typeof data;
      const inner = (data && (data.rspBody || (data.body && data.body.rspBody))) || {};
      const innerKeys = inner && typeof inner === 'object' ? Object.keys(inner).join(',') : '';
      const resObj = (inner && inner.newPlanRemainQryRes) || {};
      const resKeys = resObj && typeof resObj === 'object' ? Object.keys(resObj).join(',') : '';
      const r = retOf(data);
      sSet(ctx, STORE.planDebug, `top:[${String(keys).slice(0, 80)}] rsp:[${String(innerKeys).slice(0, 100)}] res:[${String(resKeys).slice(0, 120)}] ret:${r.rc}/${r.rd}`);
    } catch (e) {}
  }
  return data;
}

/* ---------- 单位换算 / 数字格式 ---------- */

// 移动接口单位码：03 = MB，04 = GB；也兼容直接给 KB/MB/GB/TB 文本
function unitFactorMB(unit) {
  const u = String(unit || '').trim().toUpperCase();
  if (u === '04' || u === 'GB' || u === 'G') return 1024;
  if (u === '03' || u === 'MB' || u === 'M' || u === '') return 1;
  if (u === '02' || u === 'KB' || u === 'K') return 1 / 1024;
  if (u === '05' || u === 'TB' || u === 'T') return 1024 * 1024;
  return null; // 未知单位
}

function fmtFlowMB(mb) {
  if (mb == null || !Number.isFinite(mb)) return { number: '--', unit: '' };
  const a = Math.abs(mb);
  if (a >= 1024) {
    const g = mb / 1024;
    return { number: Math.abs(g) >= 100 ? g.toFixed(1) : g.toFixed(2), unit: 'GB' };
  }
  return { number: a >= 100 ? mb.toFixed(0) : mb.toFixed(1), unit: 'MB' };
}

function num(v) {
  if (v == null || v === '') return NaN;
  const n = parseFloat(String(v).replace(/,/g, ''));
  return Number.isFinite(n) ? n : NaN;
}

function clamp01(x) { return Number.isFinite(x) ? Math.max(0, Math.min(1, x)) : 0; }

// 剩余占比：有总量就算比例；没有总量（不限量 / 接口没给）时剩余>0 视为满格并标记 noTotal
function ratio(remain, sum) {
  if (!Number.isFinite(remain)) return { percent: 0, noTotal: true };
  if (Number.isFinite(sum) && sum > 0) return { percent: clamp01(remain / sum), noTotal: false };
  return { percent: remain > 0 ? 1 : 0, noTotal: true };
}

// 递归深搜：找包含指定键的数组（应对字段嵌套位置变化）
function deepFindArrays(obj, keyName, out, seen) {
  if (!obj || typeof obj !== 'object') return;
  if (seen.has(obj)) return;
  seen.add(obj);
  if (Array.isArray(obj)) {
    if (obj.length && obj[0] && typeof obj[0] === 'object' && keyName in obj[0]) out.push(obj);
    for (const item of obj) deepFindArrays(item, keyName, out, seen);
  } else {
    for (const k of Object.keys(obj)) deepFindArrays(obj[k], keyName, out, seen);
  }
}

function parseMobile(feeData, planData, opts) {
  const o = opts || {};
  const feeInfo = (feeData && (feeData.rspBody || (feeData.body && feeData.body.rspBody))) || {};
  const planBody = (planData && (planData.rspBody || (planData.body && planData.body.rspBody))) || {};
  // 套餐数据包在 rspBody.newPlanRemainQryRes 里（兼容直接平铺的旧结构）
  const planInfo = planBody.newPlanRemainQryRes || planBody;

  // 话费（元）：接口缺字段时显示 --，不再误显示 0.00 触发“话费不足”
  let feeNum = num(feeInfo.realBalanceFee);
  if (!Number.isFinite(feeNum)) feeNum = num(feeInfo.curFee);
  const fee = {
    title: '剩余话费',
    value: Number.isFinite(feeNum) ? feeNum : null,
    number: Number.isFinite(feeNum) ? feeNum.toFixed(2) : '--',
    unit: '元',
  };

  // 流量：先直接取，取不到就深搜；实际字段名为 planRemianFlowListRes（含 List，移动原拼写 Remian）
  const flowArrDirect = Array.isArray(planInfo.planRemianFlowListRes) ? planInfo.planRemianFlowListRes
    : Array.isArray(planInfo.planRemianFlowRes) ? planInfo.planRemianFlowRes : [];
  let flowArrAll = flowArrDirect;
  let flows = flowArrDirect.filter((f) => f && f.flowtype == 0);
  if (!flows.length && planData) {
    const found = [];
    deepFindArrays(planData, 'flowRemainNum', found, new Set());
    const arr = Array.isArray(found[0]) ? found[0] : [];
    if (arr.length) flowArrAll = arr;
    flows = arr.filter((f) => f && f.flowtype == 0);
    if (!flows.length && arr.length) flows = arr.slice(0, 1); // 实在没有 flowtype 就取第一条
  }

  // 其他流量（定向等）：flowtype != 0 的各项按 MB 求和
  let otherFlow = { title: '其他流量', number: '--', unit: '', percent: 0, valueMB: null };
  const otherItems = flowArrAll.filter((f) => f && f.flowtype != null && f.flowtype != 0 && !flows.includes(f));
  if (otherItems.length) {
    let remMb = 0, sumMb = 0, any = false;
    for (const f of otherItems) {
      const k = unitFactorMB(f.unit);
      const r = num(f.flowRemainNum);
      if (k == null || !Number.isFinite(r)) continue;
      any = true;
      remMb += r * k;
      const s = num(f.flowSumNum);
      if (Number.isFinite(s)) sumMb += s * k;
    }
    if (any) {
      const u = fmtFlowMB(remMb);
      const rt = ratio(remMb, sumMb);
      otherFlow = { title: '其他流量', number: u.number, unit: u.unit, percent: rt.percent, noTotal: rt.noTotal, valueMB: remMb };
    }
  }

  let flow = { title: o.showUsedFlow ? '已用流量' : '剩余流量', number: '--', unit: '', percent: 0, valueMB: null, remainMB: null };
  if (flows.length) {
    const f0 = flows[0];
    let k = unitFactorMB(f0.unit);
    if (k == null) k = 1; // 未知单位码按 MB 处理（移动默认 03=MB）
    const remain = num(f0.flowRemainNum);
    const sum = num(f0.flowSumNum);
    if (Number.isFinite(remain)) {
      const remainMB = remain * k;
      const rt = ratio(remain, sum);
      let shownMB = remainMB;
      if (o.showUsedFlow) {
        const used = num(f0.flowUsdNum);
        if (Number.isFinite(used)) shownMB = used * k;
        else if (Number.isFinite(sum) && sum > 0) shownMB = Math.max(0, sum - remain) * k;
        else shownMB = NaN; // 算不出已用 → 显示 --
      }
      const u = fmtFlowMB(Number.isFinite(shownMB) ? shownMB : null);
      flow = {
        title: o.showUsedFlow ? '已用流量' : '剩余流量',
        number: u.number, unit: u.unit,
        percent: rt.percent, noTotal: rt.noTotal,
        valueMB: Number.isFinite(shownMB) ? shownMB : null,
        remainMB,
        totalMB: Number.isFinite(sum) && sum > 0 ? sum * k : null,
      };
    }
  }

  // 语音（分钟）
  const voiceArr = Array.isArray(planInfo.planRemianVoiceListRes) ? planInfo.planRemianVoiceListRes : [];
  let voices = voiceArr.filter((v) => v && v.voicetype == 0);
  if (!voices.length && planData) {
    const found = [];
    deepFindArrays(planData, 'voiceRemainNum', found, new Set());
    const arr = Array.isArray(found[0]) ? found[0] : [];
    voices = arr.filter((v) => v && v.voicetype == 0);
    if (!voices.length && arr.length) voices = arr.slice(0, 1);
  }
  let voice = { title: '剩余语音', number: '--', unit: '分钟', percent: 0 };
  if (voices.length) {
    const remain = num(voices[0].voiceRemainNum);
    if (Number.isFinite(remain)) {
      const rt = ratio(remain, num(voices[0].voiceSumNum));
      voice = { title: '剩余语音', number: String(Math.max(0, Math.round(remain))), unit: '分钟', percent: rt.percent, noTotal: rt.noTotal, value: remain };
    }
  }

  return { v: CM_VERSION, fee, flow, otherFlow, voice, updatedAt: Date.now() };
}

function isEmptyPlan(ds) {
  return !ds || (ds.flow.number === '--' && ds.voice.number === '--');
}

async function loadData(ctx) {
  const debug = envBool(ctx, 'CM_DEBUG', false);
  const phone = getPhone(ctx);
  if (!sGet(ctx, STORE.paramsEnc)) return { configured: false, reason: 'capture', debug };
  if (!/^\d{11}$/.test(phone)) return { configured: false, reason: 'phone', debug };

  const fetchAll = async () => {
    // 顺序请求：第一条响应可能滚动 JSESSIONID，第二条要用新的签名
    const feeData = await queryKind(ctx, 'fee');
    const planData = await queryKind(ctx, 'plan');
    return parseMobile(feeData, planData, { showUsedFlow: envBool(ctx, 'CM_SHOW_USED_FLOW', false) });
  };
  CM_DIAG = {};
  sSet(ctx, STORE.lastQueryTs, Date.now());
  try {
    let ds = await fetchAll();
    CM_DIAG.first = { valid: !isEmptyPlan(ds) };
    // 套餐为空壳 → 多为登录过期：重放登录续期，成功就再查一次
    if (isEmptyPlan(ds) && await autoRefreshSession(ctx, false)) ds = await fetchAll();
    if (isEmptyPlan(ds)) throw stageErr('session', 'empty plan');
    if (debug) ds.planDebug = sGet(ctx, STORE.planDebug);
    sSetJSON(ctx, STORE.datasource, ds);
    sSet(ctx, STORE.lastOkTs, Date.now());
    return { configured: true, ds, fromCache: false, debug };
  } catch (e) {
    let cached = sGetJSON(ctx, STORE.datasource);
    if (!cached || typeof cached !== 'object' || !cached.fee || !cached.flow || !cached.voice || isEmptyPlan(cached)) cached = null;
    const stage = (e && e.stage) || '';
    if (cached) {
      cached = Object.assign({}, cached);
      cached.stale = stage === 'session' ? '登录过期' : stage === 'network' || stage === 'timeout' ? '网络异常' : '未更新';
      cached.planDebug = debug ? `[${stage || '?'}:${errMsg(e).slice(0, 60)}]` : '';
    }
    dlog(ctx, `查询失败 ${stage}: ${errMsg(e)}${cached ? '（用缓存）' : ''}`);
    return { configured: true, ds: cached, fromCache: !!cached, debug, error: errMsg(e), stage };
  }
}


/* ==================== 渲染层（Widget DSL）· 水滴版 ==================== *
 * 三颗水滴（话费蓝 / 流量绿 / 语音紫，其他流量青），水滴内白色图标，下方大数字 + 单位 + 彩色胶囊标签。
 * 流量、语音的水位是真实剩余占比；话费接口不返回总额，话费水位 = 余额 / CM_FEE_FULL（示意）。
 * 低于阈值（话费 < CM_LOW_FEE 元；流量 / 语音剩余 < 10%）整颗水滴转红并标红数字。 */

const WARN = '#FF453A';
const TXT = { light: '#0A2540', dark: '#FFFFFF' };
const SUB = { light: '#5A6B84', dark: '#FFFFFFB3' };
const CM_BLUE = { light: '#0085D0', dark: '#6FB1FF' };
const GLASS = { light: '#FFFFFFA6', dark: '#FFFFFF1A' };
const DIVIDER = { light: '#DCE3EE', dark: '#FFFFFF24' };
const GOOD = { light: '#1F9D55', dark: '#30D158' };
const AMBER = { light: '#D97706', dark: '#FF9F0A' };

/* 水滴配色：pale 空水体 / top-bottom 水体渐变 / pill 胶囊底（自适应深浅色）/ dot 胶囊圆点 */
const DROP = {
  fee: { pale: '#DCEBFF', top: '#5EB2FF', bottom: '#2F7DE1', pill: { light: '#E8F1FF', dark: '#2F7DE14D' }, dot: '#2F7DE1' },
  flow: { pale: '#D9F5E8', top: '#3EDDB0', bottom: '#14B58A', pill: { light: '#DFF7EE', dark: '#14B58A4D' }, dot: '#14B58A' },
  other: { pale: '#D6F1FB', top: '#6FD3F5', bottom: '#1FA3D6', pill: { light: '#DDF3FB', dark: '#1FA3D64D' }, dot: '#1FA3D6' },
  voice: { pale: '#E9E2FF', top: '#B79CFF', bottom: '#8B5CF6', pill: { light: '#EFE8FF', dark: '#8B5CF64D' }, dot: '#8B5CF6' },
  warn: { pale: '#FFE1DE', top: '#FF8A7A', bottom: '#E5322B', pill: { light: '#FFE6E3', dark: '#E5322B4D' }, dot: '#E5322B' },
};

function bg() {
  return {
    type: 'linear',
    colors: [
      { light: '#FFFFFF', dark: '#0B1A33' },
      { light: '#EDF4FF', dark: '#120B24' },
      { light: '#F2EFFF', dark: '#03140F' },
    ],
    stops: [0, 0.55, 1],
    startPoint: { x: 0, y: 0 },
    endPoint: { x: 1, y: 1 },
  };
}

// 点击小组件打开的链接（可选，CM_OPEN_URL，如中国移动 App 的 URL Scheme）；默认不设置
function openUrl(ctx) {
  const u = String(envOf(ctx).CM_OPEN_URL || '').trim();
  return /^[a-z][a-z0-9+.-]*:/i.test(u) ? { url: u } : {};
}

function refreshAt(ctx, stale) {
  const mins = envNum(ctx, 'CM_REFRESH_MINUTES', 30, 5, 720);
  // 出错 / 用的是缓存时提前重试（但不早于 10 分钟）
  const m = stale ? Math.max(10, Math.min(15, mins)) : mins;
  return new Date(Date.now() + m * 60 * 1000).toISOString();
}

/* ---------- 数值读取（兼容旧版缓存结构） ---------- */

function toMB(d) {
  if (!d) return null;
  if (Number.isFinite(d.valueMB)) return d.valueMB;
  const n = parseFloat(d.number);
  if (!Number.isFinite(n)) return null;
  const k = unitFactorMB(d.unit);
  return n * (k == null ? 1 : k);
}

function remainMBOf(flow) {
  if (!flow) return null;
  if (Number.isFinite(flow.remainMB)) return flow.remainMB;
  return flow.title === '已用流量' ? null : toMB(flow);
}

function fmtMB(mb) {
  if (mb == null || !Number.isFinite(mb)) return '--';
  const u = fmtFlowMB(mb);
  return `${u.number} ${u.unit}`;
}

function feeValue(ds) {
  const f = ds && ds.fee;
  if (!f) return null;
  if (Number.isFinite(f.value)) return f.value;
  const n = parseFloat(f.number);
  return Number.isFinite(n) ? n : null;
}

function hasOther(ds) {
  const o = ds && ds.otherFlow;
  const mb = toMB(o);
  return !!(o && o.number && o.number !== '--' && mb != null && mb > 0);
}

function isLowPct(d) {
  return !!(d && d.number !== '--' && !d.noTotal && Number.isFinite(Number(d.percent)) && Number(d.percent) < 0.1);
}

function fmtFee(ds) {
  const v = feeValue(ds);
  return v == null ? '--' : v.toFixed(2);
}

/* ---------- 用量洞察 ---------- */

function dayKeyOf(d) { return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`; }

function insights(ctx, ds) {
  const now = new Date();
  const dayKey = dayKeyOf(now);
  const dim = new Date(now.getFullYear(), now.getMonth() + 1, 0).getDate();
  const daysLeft = dim - now.getDate() + 1; // 含今天
  // 通用 + 其他流量 合计剩余（显示“已用”时也用剩余量统计）
  const g = remainMBOf(ds.flow), o = hasOther(ds) ? toMB(ds.otherFlow) : null;
  const flowMB = g == null && o == null ? null : (g || 0) + (o || 0);
  let todayMB = null;
  const hist = [];
  // 只用新数据记账：缓存数据不更新快照 / 历史
  if (flowMB != null) {
    let snap = sGetJSON(ctx, 'cm_day_snap');
    if (!ds.stale) {
      // 新的一天，或流量变多（加油包 / 月初重置）→ 重新记起点
      if (!snap || snap.date !== dayKey || !Number.isFinite(snap.start) || flowMB > snap.start + 1) {
        snap = { date: dayKey, start: flowMB };
        sSetJSON(ctx, 'cm_day_snap', snap);
      }
    }
    if (snap && snap.date === dayKey && Number.isFinite(snap.start)) todayMB = Math.max(0, snap.start - flowMB);
  }
  let h = sGetJSON(ctx, 'cm_hist') || {};
  if (typeof h !== 'object') h = {};
  if (todayMB != null && !ds.stale) h[dayKey] = todayMB;
  const keep = {};
  for (let i = 7; i >= 0; i--) {
    const k = dayKeyOf(new Date(now.getTime() - i * 86400000));
    if (Number.isFinite(h[k])) keep[k] = h[k];
    if (i <= 6) hist.push(Number.isFinite(h[k]) ? h[k] : null);
  }
  if (!ds.stale) sSetJSON(ctx, 'cm_hist', keep);

  // 按近 6 天（不含今天）平均日用量预测
  let forecast = { text: '用量统计中…', color: SUB };
  if (flowMB != null) {
    const past = hist.slice(0, 6).filter((v) => v != null && v > 0);
    const vals = past.length ? past : (todayMB > 0 ? [todayMB] : []);
    if (vals.length) {
      const avg = vals.reduce((a, b) => a + b, 0) / vals.length;
      const days = avg > 0 ? Math.floor(flowMB / avg) : Infinity;
      forecast = days >= daysLeft
        ? { text: days > 999 ? '按近期速度 充足' : `够用 ${days} 天 ✓`, color: GOOD }
        : { text: `约 ${days} 天用完`, color: AMBER };
    }
  }
  const fv = feeValue(ds);
  return {
    hist, forecast, daysLeft, todayMB,
    dailyMB: flowMB != null ? flowMB / daysLeft : null,
    lowFee: fv != null && fv < envNum(ctx, 'CM_LOW_FEE', 10, 0, 10000),
  };
}

/* ---------- 水滴 SVG ---------- *
 * viewBox 100x116：水滴轮廓顶点 (50,3)，圆心 (50,70) r=36，底部 y=106。
 * 水体按剩余占比从底部往上灌，顶部带一点波浪；空水体半透明 + 细描边，深浅色背景下都清楚。 */

function normPct(p) {
  const n = Number(p);
  if (!Number.isFinite(n)) return 0;
  return clamp01(n > 1 ? n / 100 : n);
}

function dropletSvg(kind, pct, uid, warn) {
  const c = warn ? DROP.warn : (DROP[kind] || DROP.flow);
  const raw = normPct(pct);
  const p = raw <= 0 ? 0.03 : Math.max(0.06, Math.min(1, raw)); // 空也留一线水
  const yN = 106 - p * 103; // 水面高度：满 3（灌到尖顶），空 106
  const y = yN.toFixed(1);
  const amp = p >= 0.97 ? 0 : 5; // 接近满格不画波浪
  const dropPath = 'M50 3 C50 3 14 42 14 70 A36 36 0 1 0 86 70 C86 42 50 3 50 3 Z';
  const waterPath = `M0 ${y} Q25 ${(yN - amp).toFixed(1)} 50 ${y} Q75 ${(yN + amp).toFixed(1)} 100 ${y} L100 116 L0 116 Z`;
  const iconKind = kind === 'other' ? 'flow' : kind;
  const icon = (fill) => {
    if (iconKind === 'flow') {
      return [36, 44, 52, 60].map((x, i) => {
        const h = [9, 15, 21, 27][i];
        return `<rect x='${x}' y='${88 - h}' width='6' height='${h}' rx='1.5' fill='${fill}'/>`;
      }).join('');
    }
    const d = iconKind === 'fee'
      ? 'M20 4H4c-1.11 0-1.99.89-1.99 2L2 18c0 1.11.89 2 2 2h16c1.11 0 2-.89 2-2V6c0-1.11-.89-2-2-2zm0 14H4v-6h16v6zm0-10H4V6h16v2z'
      : 'M6.62 10.79c1.44 2.83 3.76 5.14 6.59 6.59l2.2-2.2c.27-.27.67-.36 1.02-.24 1.12.37 2.33.57 3.57.57.55 0 1 .45 1 1V20c0 .55-.45 1-1 1-9.39 0-17-7.61-17-17 0-.55.45-1 1-1h3.5c.55 0 1 .45 1 1 0 1.25.2 2.45.57 3.57.11.35.03.74-.25 1.02l-2.2 2.2z';
    return `<path d='${d}' fill='${fill}' transform='translate(38,62)'/>`;
  };
  // 图标：水面以上用主色，水面以下用白色（水位低时图标也看得清）
  const svg = `<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 116'>` +
    `<defs><linearGradient id='w${uid}' x1='0' y1='0' x2='0' y2='1'>` +
    `<stop offset='0' stop-color='${c.top}'/><stop offset='1' stop-color='${c.bottom}'/>` +
    `</linearGradient><clipPath id='d${uid}'><path d='${dropPath}'/></clipPath>` +
    `<clipPath id='q${uid}'><path d='${waterPath}'/></clipPath></defs>` +
    `<path d='${dropPath}' fill='${c.pale}' fill-opacity='0.92'/>` +
    `<g clip-path='url(#d${uid})'><path d='${waterPath}' fill='url(#w${uid})'/></g>` +
    `<path d='${dropPath}' fill='none' stroke='${c.bottom}' stroke-opacity='0.35' stroke-width='2'/>` +
    `<g opacity='0.85'>${icon(c.bottom)}</g>` +
    `<g clip-path='url(#q${uid})'>${icon('#fff')}</g>` +
    `<ellipse cx='36' cy='42' rx='7' ry='11' fill='#fff' fill-opacity='0.35' transform='rotate(-18 36 42)'/>` +
    `</svg>`;
  return 'data:image/svg+xml,' + encodeURIComponent(svg);
}

// 近 7 天用量柱状图（最后一根是今天）
function sparkSvg(values, color, w, h) {
  const vals = values && values.length ? values : [null, null, null, null, null, null, null];
  const n = vals.length, gap = 3, bw = (w - gap * (n - 1)) / n;
  const max = Math.max(1, ...vals.map((v) => v || 0));
  let body = '';
  vals.forEach((v, i) => {
    const bh = v ? Math.max(2, (v / max) * h) : 2;
    const op = v == null ? 0.15 : (i === n - 1 ? 1 : 0.55);
    body += `<rect x='${(i * (bw + gap)).toFixed(1)}' y='${(h - bh).toFixed(1)}' width='${bw.toFixed(1)}' height='${bh.toFixed(1)}' rx='${Math.min(2, bw / 2).toFixed(1)}' fill='${color}' fill-opacity='${op}'/>`;
  });
  return 'data:image/svg+xml,' + encodeURIComponent(`<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 ${w} ${h}'>${body}</svg>`);
}

function t(text, size, weight, color, extra) {
  return Object.assign({ type: 'text', text: String(text), font: { size, weight: weight || 'regular' }, textColor: color || TXT, maxLines: 1, minScale: 0.6 }, extra || {});
}

function glass(children, extra) {
  return Object.assign({ type: 'stack', direction: 'column', alignItems: 'start', gap: 6, padding: 12, borderRadius: 22, backgroundColor: GLASS, children }, extra || {});
}

function divider(h) {
  return { type: 'stack', width: 1, height: h || 100, backgroundColor: DIVIDER, children: [] };
}

// 更新时间 / 缓存状态：正常灰字 “13:05 更新”；缓存时红字 “登录过期 · 11-26 13:05”
function statusText(ds, fromCache) {
  const tm = ds && ds.updatedAt ? fmtTime(ds.updatedAt) : '--';
  if (fromCache || (ds && ds.stale)) return { text: `${(ds && ds.stale) || '缓存'} · ${tm}`, color: WARN };
  return { text: `${tm} 更新`, color: SUB };
}

/* ---------- 水滴列 ---------- */

function dropColumn(kind, d, label, numSize, dropW, dropH, uid, warn) {
  const data = d || { number: '--', unit: '', percent: 0 };
  const c = warn ? DROP.warn : DROP[kind];
  return {
    type: 'stack',
    direction: 'column',
    alignItems: 'center',
    gap: 2,
    flex: 1,
    children: [
      { type: 'image', src: dropletSvg(kind, data.percent, uid, warn), width: dropW, height: dropH },
      {
        type: 'stack',
        direction: 'row',
        alignItems: 'end',
        gap: 2,
        children: [
          t(data.number, numSize || 22, 'bold', warn ? WARN : TXT, { minScale: 0.5 }),
          t(data.number === '--' ? '' : (data.unit || ''), Math.max(10, Math.round((numSize || 22) * 0.5)), 'semibold', SUB, { minScale: 0.8 }),
        ],
      },
      {
        type: 'stack',
        direction: 'row',
        alignItems: 'center',
        gap: 4,
        padding: [2, 8],
        borderRadius: 99,
        backgroundColor: c.pill,
        children: [
          { type: 'text', text: '●', font: { size: 7 }, textColor: c.dot, maxLines: 1 },
          t(label, 10, 'semibold', TXT, { minScale: 0.7 }),
        ],
      },
    ],
  };
}

function headerRow(title, ds, fromCache, compact) {
  const st = statusText(ds, fromCache);
  return {
    type: 'stack',
    direction: 'row',
    alignItems: 'center',
    gap: 4,
    children: [
      compact ? t(title, 15, 'bold', CM_BLUE, { minScale: 0.8 }) : {
        type: 'stack',
        direction: 'column',
        alignItems: 'start',
        gap: 0,
        children: [
          t(title, 16, 'bold', CM_BLUE, { minScale: 0.8 }),
          t('CHINA MOBILE', 7, 'semibold', CM_BLUE, { minScale: 0.8 }),
        ],
      },
      { type: 'spacer' },
      t(st.text, 10, 'medium', st.color, { minScale: 0.8 }),
      { type: 'image', src: 'sf-symbol:cellularbars', width: 16, height: 12, color: CM_BLUE },
      t('5G', 14, 'bold', CM_BLUE, { minScale: 1 }),
    ],
  };
}

function feeDrop(ctx, ds, ins) {
  // 话费无总额：水位 = 余额 / CM_FEE_FULL（示意），欠费 / 低于阈值转红
  const v = feeValue(ds);
  const full = envNum(ctx, 'CM_FEE_FULL', 100, 1, 100000);
  return Object.assign({}, ds.fee, { number: fmtFee(ds), percent: v == null ? 0 : clamp01(v / full), noTotal: true });
}

function debugLine(ds) {
  return ds && ds.planDebug ? [t(ds.planDebug, 8, 'regular', SUB, { maxLines: 2, minScale: 0.7 })] : [];
}

function buildSmall(ctx, title, ds, fromCache) {
  const ins = insights(ctx, ds);
  const st = statusText(ds, fromCache);
  const flowWarn = isLowPct(ds.flow);
  const feeColor = ins.lowFee ? WARN : DROP.fee.bottom;
  return {
    type: 'widget',
    padding: 12,
    gap: 4,
    backgroundGradient: bg(),
    refreshAfter: refreshAt(ctx, fromCache),
    ...openUrl(ctx),
    children: [
      {
        type: 'stack',
        direction: 'row',
        alignItems: 'center',
        gap: 4,
        children: [
          t(title, 13, 'bold', CM_BLUE, { minScale: 0.7 }),
          { type: 'spacer' },
          t(`¥${fmtFee(ds)}`, 13, 'bold', feeColor, { minScale: 0.7 }),
        ],
      },
      {
        type: 'stack',
        direction: 'row',
        alignItems: 'center',
        gap: 8,
        flex: 1,
        children: [
          { type: 'image', src: dropletSvg('flow', ds.flow.percent, 's', flowWarn), width: 54, height: 63 },
          {
            type: 'stack',
            direction: 'column',
            alignItems: 'start',
            gap: 1,
            flex: 1,
            children: [
              t(ds.flow.title || '剩余流量', 10, 'medium', SUB, { minScale: 0.8 }),
              {
                type: 'stack',
                direction: 'row',
                alignItems: 'end',
                gap: 2,
                children: [
                  t(ds.flow.number, 22, 'bold', flowWarn ? WARN : TXT, { minScale: 0.5 }),
                  t(ds.flow.number === '--' ? '' : (ds.flow.unit || ''), 11, 'semibold', SUB, { minScale: 0.8 }),
                ],
              },
              t(`语音 ${ds.voice.number}${ds.voice.number === '--' ? '' : ' 分钟'}`, 11, 'semibold', isLowPct(ds.voice) ? WARN : TXT, { minScale: 0.7 }),
            ],
          },
        ],
      },
      t(hasOther(ds) ? `其他 ${ds.otherFlow.number}${ds.otherFlow.unit || ''} · 今日 ${fmtMB(ins.todayMB)}` : `今日 ${fmtMB(ins.todayMB)} · 剩 ${ins.daysLeft} 天`,
        9, 'medium', SUB, { minScale: 0.7 }),
      t(st.text, 9, 'medium', st.color, { minScale: 0.7 }),
    ],
  };
}

function buildMedium(ctx, title, ds, fromCache) {
  const ins = insights(ctx, ds);
  const foot = [`今日 ${fmtMB(ins.todayMB)}`];
  if (hasOther(ds)) foot.push(`其他 ${ds.otherFlow.number}${ds.otherFlow.unit || ''}`);
  foot.push(`本月剩 ${ins.daysLeft} 天`);
  foot.push(ins.forecast.text);
  return {
    type: 'widget',
    padding: [10, 14],
    gap: 4,
    backgroundGradient: bg(),
    refreshAfter: refreshAt(ctx, fromCache),
    ...openUrl(ctx),
    children: [
      headerRow(title, ds, fromCache, true),
      {
        type: 'stack',
        direction: 'row',
        alignItems: 'center',
        gap: 4,
        flex: 1,
        children: [
          dropColumn('fee', feeDrop(ctx, ds, ins), '剩余话费', 20, 52, 60, 'm1', ins.lowFee),
          divider(84),
          dropColumn('flow', ds.flow, ds.flow.title || '剩余流量', 20, 52, 60, 'm2', isLowPct(ds.flow)),
          divider(84),
          dropColumn('voice', ds.voice, '剩余语音', 20, 52, 60, 'm3', isLowPct(ds.voice)),
        ],
      },
      t(foot.join(' · '), 9, 'medium', SUB, { minScale: 0.6 }),
      ...debugLine(ds),
    ],
  };
}

function buildLarge(ctx, title, ds, fromCache) {
  const ins = insights(ctx, ds);
  const phone = getPhone(ctx);
  const masked = /^\d{11}$/.test(phone) ? `${phone.slice(0, 3)} **** ${phone.slice(7)}` : '';
  const other = hasOther(ds);
  const W = other ? 66 : 78, H = other ? 77 : 91, N = other ? 22 : 26;
  const cols = [
    dropColumn('fee', feeDrop(ctx, ds, ins), '剩余话费', N, W, H, 'l1', ins.lowFee),
    divider(120),
    dropColumn('flow', ds.flow, ds.flow.title || '剩余流量', N, W, H, 'l2', isLowPct(ds.flow)),
  ];
  if (other) {
    cols.push(divider(120));
    cols.push(dropColumn('other', ds.otherFlow, '其他流量', N, W, H, 'l4', false));
  }
  cols.push(divider(120));
  cols.push(dropColumn('voice', ds.voice, '剩余语音', N, W, H, 'l3', isLowPct(ds.voice)));
  return {
    type: 'widget',
    padding: [12, 14],
    gap: 8,
    backgroundGradient: bg(),
    refreshAfter: refreshAt(ctx, fromCache),
    ...openUrl(ctx),
    children: [
      headerRow(title, ds, fromCache, false),
      { type: 'spacer', length: 2 },
      { type: 'stack', direction: 'row', alignItems: 'center', gap: 2, children: cols },
      { type: 'spacer' },
      glass(
        [
          {
            type: 'stack',
            direction: 'row',
            alignItems: 'center',
            gap: 6,
            children: [
              { type: 'image', src: sparkSvg(ins.hist, DROP.flow.bottom, 70, 14), width: 50, height: 12 },
              t(`今日 ${fmtMB(ins.todayMB)}`, 10, 'semibold', TXT, { minScale: 0.8 }),
              t(`日均可用 ${fmtMB(ins.dailyMB)}`, 10, 'medium', SUB, { minScale: 0.8 }),
              { type: 'spacer' },
              t(ins.forecast.text, 10, 'semibold', ins.forecast.color, { minScale: 0.8 }),
            ],
          },
        ],
        { padding: [8, 10], borderRadius: 12, gap: 0 }
      ),
      {
        type: 'stack',
        direction: 'row',
        alignItems: 'center',
        gap: 6,
        children: [
          ...(masked ? [t(masked, 10, 'medium', SUB, { font: { size: 10, weight: 'medium', family: 'Menlo' } })] : []),
          { type: 'spacer' },
          t(`本月剩 ${ins.daysLeft} 天`, 10, 'medium', SUB, { minScale: 0.8 }),
        ],
      },
      ...debugLine(ds),
    ],
  };
}

function buildLockScreen(ctx, title, ds, family, fromCache) {
  const ins = insights(ctx, ds);
  const voiceStr = ds.voice.number === '--' ? '--' : `${ds.voice.number}分`;
  const flowStr = ds.flow.number === '--' ? '--' : `${ds.flow.number}${ds.flow.unit}`;
  const mark = fromCache ? ' ⚠︎' : '';
  if (family === 'accessoryInline') {
    return { type: 'widget', refreshAfter: refreshAt(ctx, fromCache), children: [{ type: 'text', text: `¥${fmtFee(ds)} · ${flowStr} · ${voiceStr}${mark}`, maxLines: 1, minScale: 0.6 }] };
  }
  if (family === 'accessoryCircular') {
    return {
      type: 'widget',
      padding: 6,
      refreshAfter: refreshAt(ctx, fromCache),
      backgroundImage: dropletSvg('flow', ds.flow.percent, 'c', isLowPct(ds.flow)),
      children: [
        { type: 'spacer' },
        {
          type: 'stack',
          direction: 'column',
          alignItems: 'center',
          gap: 0,
          children: [
            { type: 'text', text: String(ds.flow.number), font: { size: 14, weight: 'bold' }, textColor: '#FFFFFF', textAlign: 'center', maxLines: 1, minScale: 0.5, shadowColor: '#00000066', shadowRadius: 2 },
            { type: 'text', text: ds.flow.unit || '', font: { size: 9, weight: 'semibold' }, textColor: '#FFFFFF', textAlign: 'center', opacity: 0.85, maxLines: 1 },
          ],
        },
        { type: 'spacer' },
      ],
    };
  }
  return {
    type: 'widget',
    padding: [2, 4],
    gap: 2,
    refreshAfter: refreshAt(ctx, fromCache),
    children: [
      { type: 'text', text: `¥${fmtFee(ds)}${ins.lowFee ? ' · 话费不足' : ''}${mark}`, font: { size: 'footnote', weight: 'bold' }, maxLines: 1, minScale: 0.6 },
      { type: 'text', text: `流量 ${flowStr} · 语音 ${voiceStr}`, font: { size: 'caption2', weight: 'semibold' }, maxLines: 1, minScale: 0.6 },
      { type: 'text', text: ins.todayMB != null ? `今日 ${fmtMB(ins.todayMB)} · 日均 ${fmtMB(ins.dailyMB)}` : `本月剩 ${ins.daysLeft} 天`, font: { size: 'caption2' }, opacity: 0.7, maxLines: 1, minScale: 0.6 },
    ],
  };
}

function buildError(ctx, title, message, extra) {
  const family = (ctx && ctx.widgetFamily) || 'systemSmall';
  if (String(family).startsWith('accessory')) {
    return { type: 'widget', refreshAfter: refreshAt(ctx, true), children: [{ type: 'text', text: `${title}：${message}`, font: { size: 'caption2' }, maxLines: family === 'accessoryInline' ? 1 : 3, minScale: 0.6 }] };
  }
  const children = [
    t(title, 'footnote', 'semibold', CM_BLUE),
    { type: 'spacer' },
    { type: 'image', src: 'sf-symbol:exclamationmark.triangle.fill', width: 22, height: 22, color: AMBER },
    t(message, 'caption1', 'medium', TXT, { maxLines: 4, minScale: 0.7 }),
  ];
  if (extra) children.push(t(extra, 'caption2', 'regular', SUB, { maxLines: 3, minScale: 0.7 }));
  children.push({ type: 'spacer' });
  return { type: 'widget', padding: 14, gap: 6, backgroundGradient: bg(), refreshAfter: refreshAt(ctx, true), ...openUrl(ctx), children };
}

function renderDs(ctx, title, ds, fromCache) {
  const family = ctx.widgetFamily || 'systemSmall';
  if (family === 'systemLarge' || family === 'systemExtraLarge') return buildLarge(ctx, title, ds, fromCache);
  if (family === 'systemMedium') return buildMedium(ctx, title, ds, fromCache);
  if (String(family).startsWith('accessory')) return buildLockScreen(ctx, title, ds, family, fromCache);
  return buildSmall(ctx, title, ds, fromCache);
}

async function handleWidget(ctx) {
  const title = String(envOf(ctx).CM_TITLE || '').trim() || '中国移动';
  setBudget(envNum(ctx, 'CM_WIDGET_BUDGET', 25, 8, 120) * 1000);
  const r = await loadData(ctx);

  if (!r.configured) {
    if (r.reason === 'phone') return buildError(ctx, title, '请在模块设置里填写手机号（CM_PHONENUMBER，11 位）', '');
    return buildError(ctx, title, '还没抓到登录参数：打开「中国移动」App，用短信验证码登录一次', '');
  }
  if (!r.ds) {
    const hint = r.stage === 'decrypt'
      ? '解密失败：可能 App 升级了加密，请重新打开 App 抓一次'
      : r.stage === 'network' || r.stage === 'timeout'
        ? '网络请求失败，稍后自动重试'
        : r.stage === 'capture'
          ? '登录参数损坏：打开「中国移动」App 重新登录一次'
          : '登录已过期：打开「中国移动」App 停留几秒，再回来看';
    return buildError(ctx, title, hint, r.debug ? `错误: ${r.error || ''}` : '');
  }
  return renderDs(ctx, title, r.ds, r.fromCache);
}

/* ==================== 保活（schedule） ==================== */

async function handleKeepAlive(ctx) {
  const interval = envNum(ctx, 'CM_KEEPALIVE_INTERVAL', 30, 0, 1440);
  if (interval <= 0) return; // 关闭保活
  // 节流：距上次真正请求移动接口（含小组件刷新）不足间隔就跳过，cron 只是“检查频率”
  const since = Date.now() - sInt(ctx, STORE.lastQueryTs);
  if (since < interval * 60 * 1000 - 60 * 1000) {
    dlog(ctx, `保活跳过：${Math.round(since / 60000)} 分钟前刚查过`, true);
    return;
  }
  setBudget(envNum(ctx, 'CM_KEEPALIVE_BUDGET', 80, 15, 590) * 1000);
  const r = await loadData(ctx);
  if (!r.configured) { dlog(ctx, `保活跳过：未配置（${r.reason}）`); return; }
  const expired = r.stage === 'session' || !r.ds || r.fromCache;
  dlog(ctx, `保活 ${expired ? '失败:' + (r.error || '') : '成功'}`);
  if (!expired) { try { await maybeProactiveRenew(ctx); } catch (e) {} }

  // 可选诊断（默认关）：失败每次报；成功只在由失败转成功、或距上次成功报告超 3 小时时报
  const lastOkRep = sInt(ctx, 'cm_diag_ok_ts');
  const prevFail = sGet(ctx, 'cm_diag_state') === 'fail';
  if (expired || prevFail || Date.now() - lastOkRep > 3 * 3600 * 1000) {
    await cmReport(ctx, { ok: !expired, stage: r.stage || '', err: r.error || '', fails: sInt(ctx, 'cm_expire_fails') });
    if (!expired) sSet(ctx, 'cm_diag_ok_ts', Date.now());
  }
  sSet(ctx, 'cm_diag_state', expired ? 'fail' : 'ok');

  if (expired && r.stage === 'session') {
    // 连续 3 次都判过期才提醒，避免接口偶发空壳误报；6 小时内最多提醒一次
    const fails = sInt(ctx, 'cm_expire_fails') + 1;
    sSet(ctx, 'cm_expire_fails', fails);
    const last = sInt(ctx, 'cm_expire_notify');
    if (fails >= 3 && Date.now() - last > 6 * 3600 * 1000) {
      sSet(ctx, 'cm_expire_notify', Date.now());
      try { ctx.notify({ title: '中国移动', body: '登录已过期，打开「中国移动」App 停留几秒即可恢复' }); } catch (e) {}
    }
  } else if (!expired) {
    sSet(ctx, 'cm_expire_notify', '0');
    sSet(ctx, 'cm_expire_fails', '0');
  }
}

/* ==================== 入口：单文件多模式 ==================== */

export default async function (ctx) {
  // 1) request / response 捕获：任何异常都放行，绝不影响 App 流量
  if (ctx && ctx.request && ctx.request.url) {
    try {
      if (!envBool(ctx, 'CM_CAPTURE', true)) return undefined;
      if (ctx.response && (ctx.response.status || ctx.response.headers)) return await handleRespCapture(ctx);
      return await handleCapture(ctx);
    } catch (e) {
      return undefined;
    }
  }
  // 2) schedule 保活（ctx.cron 只在 schedule 脚本里存在；兼容旧的 CM_KEEPALIVE=true）
  if (ctx && (ctx.cron || envBool(ctx, 'CM_KEEPALIVE', false))) {
    try { await handleKeepAlive(ctx); } catch (e) { dlog(ctx, `保活异常: ${errMsg(e)}`); }
    return undefined;
  }
  // 3) generic 小组件：保证一定返回 widget（异常时退回缓存，再不行显示错误卡片）
  const title = String(envOf(ctx).CM_TITLE || '').trim() || '中国移动';
  try {
    return await handleWidget(ctx);
  } catch (e) {
    dlog(ctx, `小组件异常: ${errMsg(e)}`);
    try {
      const cached = sGetJSON(ctx, STORE.datasource);
      if (cached && cached.fee && cached.flow && cached.voice) return renderDs(ctx, title, Object.assign({}, cached, { stale: '未更新' }), true);
    } catch (e2) {}
    return buildError(ctx, title, '小组件出错了，稍后自动重试', envBool(ctx, 'CM_DEBUG', false) ? errMsg(e) : '');
  }
}
