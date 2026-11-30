/**
 * 全站http配置
 *
 * axios参数说明
 * isSerialize是否开启form表单提交
 * isToken是否需要token
 */
import axios from 'axios'
import store from '@/store/';
import router from '@/router/'
import { serialize } from 'utils/util'
import { getToken } from 'utils/auth'
import { ElMessage } from 'element-plus'
import website from '@/config/website';
import NProgress from 'nprogress' // progress bar
import 'nprogress/nprogress.css' // progress bar style
import { Base64 } from 'js-base64';
import { isURL } from 'utils/validate';
import { baseUrl } from '@/config/env';
import { encrypt as sm2Encrypt } from '@/utils/sm2';
import { generateKey, encrypt as encryptBody, decrypt as decryptBody } from '@/utils/envelope';

// 报文加密会话密钥请求头，值为 SM2 公钥加密后的会话密钥
const CRYPTO_KEY_HEADER = 'Blade-Crypto-Key';
// 加密响应固定为 text/plain，鉴权失败与异常响应仍是 JSON 明文
const isEncryptedResponse = res =>
  String(res.headers['content-type'] || '').startsWith('text/plain');

axios.defaults.timeout = 10000;
//返回其他状态吗
axios.defaults.validateStatus = function (status) {
  return status >= 200 && status <= 500; // 默认的
};
//跨域请求，允许保存cookie
axios.defaults.withCredentials = true;
// NProgress Configuration
NProgress.configure({
  showSpinner: false
});
//HTTPrequest拦截
axios.interceptors.request.use(config => {
  NProgress.start() // start progress bar
  //地址为已经配置状态则不添加前缀
  if (!isURL(config.url) && !config.url.startsWith(baseUrl)) {
    config.url = baseUrl + config.url;
  }
  const meta = (config.meta || {});
  config.headers['Authorization'] = `Basic ${Base64.encode(`${website.clientId}:${website.clientSecret}`)}`;
  //headers传递token是否加密
  const isToken = meta.isToken === false;
  const cryptoToken = config.cryptoToken === true;
  const token = getToken();
  if (token && !isToken) {
    config.headers[website.Authorization] = cryptoToken
      ? 'crypto ' + sm2Encrypt(token)
      : 'bearer ' + token;
  }
  //判断传递数据是否加密
  if (config.cryptoData === true) {
    const sessionKey = generateKey();
    config._cryptoKey = sessionKey;
    config.headers[CRYPTO_KEY_HEADER] = sm2Encrypt(sessionKey);
    if (config.params) {
      config.params = { data: encryptBody(JSON.stringify(config.params), sessionKey) };
    }
    if (config.data) {
      config.text = true;
      config.data = encryptBody(JSON.stringify(config.data), sessionKey);
    }
  }
  //headers中配置serialize为true开启序列化
  if (config.method === 'post' && meta.isSerialize === true) {
    config.data = serialize(config.data);
  }
  //headers中配置text请求
  if (config.text === true) {
    config.headers['Content-Type'] = 'text/plain';
  }
  return config
}, error => {
  return Promise.reject(error)
});
//HTTPresponse拦截
axios.interceptors.response.use(res => {
  NProgress.done();
  //解析加密报文
  if (res.config.cryptoData === true && isEncryptedResponse(res)) {
    res.data = JSON.parse(decryptBody(res.data, res.config._cryptoKey));
  }
  const status = res.data.code || 200
  const statusWhiteList = website.statusWhiteList || [];
  const message = res.data.msg || '未知错误';
  //如果在白名单里则自行catch逻辑处理
  if (statusWhiteList.includes(status)) return Promise.reject(res);
  //如果是401则跳转到登录页面
  if (status === 401) store.dispatch('FedLogOut').then(() => router.push({ path: '/login' }));
  // 如果请求为非200否者默认统一处理
  if (status !== 200) {
    ElMessage({
      message: message,
      type: 'error'
    })
    return Promise.reject(new Error(message))
  }
  return res;
}, error => {
  NProgress.done();
  return Promise.reject(new Error(error));
})

export default axios;
