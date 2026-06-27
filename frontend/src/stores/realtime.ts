/** 实时告警状态管理。
 *
 * 管理 SSE 连接状态与最近 50 条实时告警列表。Layout 在挂载时调用 connect()，
 * 新告警通过 SSE 到达后 unshift 到列表头部。
 */

import { create } from 'zustand';
import {
  connectAlertStream,
  disconnect,
  type RealtimeEvent,
  type RealtimeEventType,
} from '@/api/stream';

export type ConnectionState = 'disconnected' | 'connecting' | 'connected';

const MAX_ALERTS = 50;

interface RealtimeAlert {
  event_type: string;
  timestamp: string;
  data: Record<string, unknown>;
}

interface RealtimeState {
  connectionState: ConnectionState;
  alerts: RealtimeAlert[];
  connect: (type?: RealtimeEventType) => void;
  disconnectStream: () => void;
  clearAlerts: () => void;
}

export const useRealtimeStore = create<RealtimeState>((set, get) => ({
  connectionState: 'disconnected',
  alerts: [],

  connect: (type: RealtimeEventType = 'alerts') => {
    if (get().connectionState === 'connected' || get().connectionState === 'connecting') {
      return;
    }
    set({ connectionState: 'connecting' });
    connectAlertStream(type, (event: RealtimeEvent) => {
      // onopen 后标记 connected（EventSource 无 onopen 暴露到 store，用首条事件近似）
      if (get().connectionState !== 'connected') {
        set({ connectionState: 'connected' });
      }
      set((state) => ({
        alerts: [{ ...event }, ...state.alerts].slice(0, MAX_ALERTS),
      }));
    });
  },

  disconnectStream: () => {
    disconnect();
    set({ connectionState: 'disconnected' });
  },

  clearAlerts: () => set({ alerts: [] }),
}));
