import website from '@/config/website';
import smCrypto from 'sm-crypto';

/**
 * 以认证配置的公钥做 SM2 加密，用于登录密码、令牌头与报文会话密钥的加密传输。
 * 密文按 C1C2C3 顺序输出；公钥缺失或格式错误导致加密失败时返回空串，由服务端按凭证无效拒绝
 */
export function encrypt(data: string): string {
  try {
    // 服务端按首两位是否为 04 判断密文是否带未压缩点标识，sm-crypto 省略该标识，x 坐标首字节恰为 0x04 时会被误判，始终补齐消除歧义
    return '04' + smCrypto.sm2.doEncrypt(data, website.auth.publicKey, 0);
  } catch {
    return '';
  }
}
