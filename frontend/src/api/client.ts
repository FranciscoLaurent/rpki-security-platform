import axios, { AxiosError, AxiosRequestConfig, InternalAxiosRequestConfig } from 'axios';
import { message } from 'antd';
import { useAuthStore } from '@/stores/auth';
import type { TokenInfo } from '@/types';

/** 创建 axios 实例 */
const client = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || '/api/v1',
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json',
  },
});

/** 请求拦截器：自动添加 Authorization 头 */
client.interceptors.request.use(
  (config: InternalAxiosRequestConfig) => {
    const token = useAuthStore.getState().token;
    if (token && config.headers) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error: AxiosError) => {
    return Promise.reject(error);
  },
);

/** 是否正在刷新令牌（避免并发刷新） */
let isRefreshing = false;
/** 刷新期间暂挂的请求回调队列，刷新成功后统一重试 */
let pendingQueue: Array<() => void> = [];

/** 释放暂挂队列：使用最新令牌重试所有排队请求 */
function retryPendingQueue(): void {
  pendingQueue.forEach((cb) => cb());
  pendingQueue = [];
}

/** 清除登录态并跳转登录页 */
function forceLogout(): void {
  useAuthStore.getState().clearAuth();
  message.error('登录已过期，请重新登录');
  window.location.href = '/login';
}

/** 响应拦截器：统一处理错误，401 时尝试静默刷新令牌后重试 */
client.interceptors.response.use(
  (response) => response.data,
  async (error: AxiosError<{ detail?: unknown }>) => {
    const originalRequest = error.config as
      | (InternalAxiosRequestConfig & { _retry?: boolean })
      | undefined;

    if (error.response) {
      const { status, data } = error.response;

      if (status === 401 && originalRequest) {
        const isRefreshCall = originalRequest.url?.includes('/auth/refresh');
        const refreshToken = useAuthStore.getState().refreshToken;

        // 刷新令牌接口本身失败：交由外层 try/catch 统一登出
        if (isRefreshCall) {
          return Promise.reject(error);
        }

        // 无刷新令牌或已重试过：直接登出，避免死循环
        if (!refreshToken || originalRequest._retry) {
          forceLogout();
          return Promise.reject(error);
        }

        // 已有刷新在进行中：将请求排队，待刷新完成后重试
        if (isRefreshing) {
          return new Promise((resolve, reject) => {
            pendingQueue.push(() => {
              originalRequest._retry = true;
              if (originalRequest.headers) {
                originalRequest.headers.Authorization = `Bearer ${useAuthStore.getState().token}`;
              }
              client.request(originalRequest).then(resolve).catch(reject);
            });
          });
        }

        // 发起刷新
        originalRequest._retry = true;
        isRefreshing = true;
        try {
          const tokenInfo = await post<TokenInfo>('/auth/refresh', {
            refresh_token: refreshToken,
          });
          useAuthStore.getState().setTokens(tokenInfo.access_token, tokenInfo.refresh_token);
          // 释放并重试排队请求
          retryPendingQueue();
          // 重试原始请求
          if (originalRequest.headers) {
            originalRequest.headers.Authorization = `Bearer ${tokenInfo.access_token}`;
          }
          return client.request(originalRequest);
        } catch (refreshError) {
          // 刷新失败：清空队列并登出
          pendingQueue = [];
          forceLogout();
          return Promise.reject(refreshError);
        } finally {
          isRefreshing = false;
        }
      }

      // 非 401 错误：统一提示
      // detail 可能是字符串（普通错误）或数组（FastAPI 422 验证错误）
      let errorMsg: string;
      if (typeof data?.detail === 'string') {
        errorMsg = data.detail;
      } else if (Array.isArray(data?.detail)) {
        errorMsg = data.detail
          .map((e: { msg?: string }) => e?.msg ?? JSON.stringify(e))
          .join('; ');
      } else {
        errorMsg = `请求失败 (${status})`;
      }
      message.error(errorMsg);
    } else if (error.request) {
      message.error('网络异常，请检查网络连接');
    } else {
      message.error('请求配置错误');
    }
    return Promise.reject(error);
  },
);

/** 封装 GET 请求 */
export function get<T = unknown>(url: string, config?: AxiosRequestConfig): Promise<T> {
  return client.get(url, config);
}

/** 封装 POST 请求 */
export function post<T = unknown>(
  url: string,
  data?: unknown,
  config?: AxiosRequestConfig,
): Promise<T> {
  return client.post(url, data, config);
}

/** 封装 PUT 请求 */
export function put<T = unknown>(
  url: string,
  data?: unknown,
  config?: AxiosRequestConfig,
): Promise<T> {
  return client.put(url, data, config);
}

/** 封装 DELETE 请求 */
export function del<T = unknown>(url: string, config?: AxiosRequestConfig): Promise<T> {
  return client.delete(url, config);
}

export default client;
