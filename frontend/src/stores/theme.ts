/** 主题与语言偏好状态。
 *
 * 暗色/亮色主题切换，中英文切换。偏好持久化到 localStorage。
 */

import { create } from 'zustand';
import { persist } from 'zustand/middleware';

type ThemeMode = 'light' | 'dark';
type Locale = 'zh-CN' | 'en-US';

interface ThemeState {
  mode: ThemeMode;
  locale: Locale;
  toggleTheme: () => void;
  setLocale: (locale: Locale) => void;
}

export const useThemeStore = create<ThemeState>()(
  persist(
    (set) => ({
      mode: 'light',
      locale: 'zh-CN',
      toggleTheme: () =>
        set((state) => ({ mode: state.mode === 'light' ? 'dark' : 'light' })),
      setLocale: (locale) => set({ locale }),
    }),
    { name: 'rpki-theme' },
  ),
);
