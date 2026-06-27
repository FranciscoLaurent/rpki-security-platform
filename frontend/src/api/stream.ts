/** SSE 实时事件流封装。
 *
 * 浏览器原生 EventSource 无法携带 Authorization 头，故通过 ``?token=`` 查询参数
 * 传递 JWT。支持断线指数退避重连（1/2/4/8s 封顶 8s）。
 */

import { useAuthStore } from '@/stores/auth';

const BASE_URL = '/api/v1/streams';

export type RealtimeEventType = 'alerts' | 'bgp' | 'system' | 'all';

export interface RealtimeEvent {
  event_type: string;
  timestamp: string;
  data: Record<string, unknown>;
}

type EventHandler = (event: RealtimeEvent) => void;

let eventSource: EventSource | null = null;
let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
let reconnectAttempts = 0;
let currentHandler: EventHandler | null = null;
let currentType: RealtimeEventType = 'alerts';
const MAX_BACKOFF = 8000;

/** 连接 SSE 实时事件流。
 *
 * @param type 流类型 alerts/bgp/system/all
 * @param onEvent 事件回调
 */
export function connectAlertStream(type: RealtimeEventType, onEvent: EventHandler): void {
  currentType = type;
  currentHandler = onEvent;
  reconnectAttempts = 0;
  doConnect();
}

function doConnect(): void {
  disconnectEventSource();
  const token = useAuthStore.getState().token;
  const url = `${BASE_URL}/${currentType}?token=${encodeURIComponent(token ?? '')}`;
  eventSource = new EventSource(url);

  eventSource.onopen = () => {
    reconnectAttempts = 0;
  };

  // 按事件名分发（alert/bgp/system/ping）
  ['alert', 'bgp', 'system'].forEach((eventName) => {
    eventSource?.addEventListener(eventName, (e: MessageEvent) => {
      if (!currentHandler) return;
      try {
        const parsed = JSON.parse(e.data) as RealtimeEvent;
        currentHandler(parsed);
      } catch {
        // 忽略解析失败
      }
    });
  });

  eventSource.onerror = () => {
    // 断线指数退避重连
    disconnectEventSource();
    const backoff = Math.min(1000 * 2 ** reconnectAttempts, MAX_BACKOFF);
    reconnectAttempts += 1;
    reconnectTimer = setTimeout(doConnect, backoff);
  };
}

function disconnectEventSource(): void {
  if (eventSource) {
    eventSource.close();
    eventSource = null;
  }
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
}

/** 断开 SSE 连接。 */
export function disconnect(): void {
  disconnectEventSource();
  currentHandler = null;
  reconnectAttempts = 0;
}
