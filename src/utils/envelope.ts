import smCrypto from 'sm-crypto';

/**
 * 报文信封：开启报文加密的请求为每次请求生成会话密钥，请求体以 SM4-CBC 加密并附 HMAC-SM3 认证标签，
 * 会话密钥经 SM2 公钥加密后随请求头发送；响应体用同一会话密钥先验签再解密。
 * 信封全程以 hex 串表示：IV、密文、认证标签依次拼接
 */

// 会话密钥 32 字节：前 16 字节为 SM4 密钥，后 16 字节为 HMAC-SM3 密钥
const KEY_HEX_LENGTH = 32;
/** SM4 分组长度的 IV，16 字节 */
const IV_HEX_LENGTH = 32;
/** HMAC-SM3 输出，32 字节 */
const TAG_HEX_LENGTH = 64;

/**
 * 生成指定字节数的随机 hex 串。取自浏览器的密码学安全随机源：密钥与 IV 必须不可预测，
 * Math.random 不满足这一要求
 */
const randomHex = (bytes: number) =>
  Array.from(crypto.getRandomValues(new Uint8Array(bytes)), byte =>
    byte.toString(16).padStart(2, '0')
  ).join('');

/**
 * hex 串转为字节数组。sm3 接收字符串时按文本计算杂凑，认证标签须对 IV 与密文的原始字节计算，
 * 与服务端的校验口径一致
 */
const hexToBytes = (hex: string) =>
  Uint8Array.from(hex.match(/[0-9a-f]{2}/gi) ?? [], byte => parseInt(byte, 16));

/** 会话密钥的前半段，作 SM4 加解密密钥 */
const cipherKey = (key: string) => key.slice(0, KEY_HEX_LENGTH);

/** 会话密钥的后半段，作 HMAC-SM3 密钥；加密与认证分用两段密钥，避免同一密钥在两种算法间复用 */
const macKey = (key: string) => key.slice(KEY_HEX_LENGTH);

/** 计算认证标签：对「IV + 密文」做 HMAC-SM3，先加密后认证，篡改 IV 或密文都会使校验失败 */
const tagOf = (bodyHex: string, key: string) =>
  smCrypto.sm3(hexToBytes(bodyHex), { key: macKey(key) });

/**
 * 生成会话密钥：32 字节随机数的 hex 串。每个加密请求独立生成，
 * 请求体与该请求的响应体共用同一密钥
 */
export const generateKey = () => randomHex(32);

/**
 * 封装报文：以随机 IV 做 SM4-CBC 加密（PKCS#7 填充），再对「IV + 密文」计算 HMAC-SM3 标签，
 * 输出「IV + 密文 + 标签」的 hex 串
 * @param data 待加密的明文，通常为 JSON 序列化后的请求参数或请求体
 * @param key generateKey 生成的会话密钥
 */
export function encrypt(data: string, key: string) {
  const iv = randomHex(16);
  const body = iv + smCrypto.sm4.encrypt(data, cipherKey(key), { mode: 'cbc', iv });
  return body + tagOf(body, key);
}

/**
 * 拆解报文：先校验认证标签再解密，未通过校验的报文不进入解密。
 * 校验失败抛出错误，由请求拦截链按请求失败处理
 * @param data 服务端返回的「IV + 密文 + 标签」hex 串
 * @param key 发起该请求时使用的会话密钥
 * @returns 解密后的明文
 */
export function decrypt(data: string, key: string) {
  const body = data.slice(0, -TAG_HEX_LENGTH);
  if (tagOf(body, key) !== data.slice(-TAG_HEX_LENGTH)) {
    throw new Error('响应报文校验失败');
  }
  return smCrypto.sm4.decrypt(body.slice(IV_HEX_LENGTH), cipherKey(key), {
    mode: 'cbc',
    iv: body.slice(0, IV_HEX_LENGTH),
  });
}
