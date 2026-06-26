import { create } from 'zustand';
import { persist } from 'zustand/middleware';

/** 角色信息（来自 /auth/me） */
export interface RoleInfo {
  id: number;
  name: string;
  code: string;
  permissions: string[];
}

/** 当前用户摘要：用于前端路由与按钮级权限控制 */
export interface UserInfo {
  roles: RoleInfo[];
  permissions: string[];
  isSuperuser: boolean;
}

interface AuthState {
  /** 访问令牌 */
  token: string | null;
  /** 刷新令牌（用于 401 静默续期） */
  refreshToken: string | null;
  /** 用户名 */
  username: string | null;
  /** 角色列表 */
  roles: RoleInfo[];
  /** 权限编码列表（由角色聚合） */
  permissions: string[];
  /** 是否为超级管理员 */
  isSuperuser: boolean;
  /** 用户权限信息是否已加载（页面刷新后需重新拉取 /auth/me） */
  userLoaded: boolean;
  /** 设置访问令牌与用户名（登录时调用） */
  setAuth: (token: string, username: string) => void;
  /** 同时设置访问与刷新令牌 */
  setTokens: (accessToken: string, refreshToken: string) => void;
  /** 设置刷新令牌 */
  setRefreshToken: (refreshToken: string) => void;
  /** 设置当前用户角色/权限/超管标识 */
  setUser: (user: UserInfo) => void;
  /** 是否拥有指定权限（超管自动放行） */
  hasPermission: (code: string) => boolean;
  /** 清除认证信息（登出） */
  clearAuth: () => void;
}

/** 认证状态管理（基于 zustand + persist 持久化） */
export const useAuthStore = create<AuthState>()(
  persist(
    (set, get) => ({
      token: null,
      refreshToken: null,
      username: null,
      roles: [],
      permissions: [],
      isSuperuser: false,
      userLoaded: false,
      setAuth: (token, username) => set({ token, username }),
      setTokens: (accessToken, refreshToken) => set({ token: accessToken, refreshToken }),
      setRefreshToken: (refreshToken) => set({ refreshToken }),
      setUser: (user) =>
        set({
          roles: user.roles,
          permissions: user.permissions,
          isSuperuser: user.isSuperuser,
          userLoaded: true,
        }),
      hasPermission: (code) => {
        const { isSuperuser, permissions } = get();
        return isSuperuser || permissions.includes(code);
      },
      clearAuth: () =>
        set({
          token: null,
          refreshToken: null,
          username: null,
          roles: [],
          permissions: [],
          isSuperuser: false,
          userLoaded: false,
        }),
    }),
    {
      name: 'rpki-auth-storage',
      // userLoaded 不持久化：刷新页面后强制重新拉取 /auth/me，保证权限为最新
      partialize: (state) => ({
        token: state.token,
        refreshToken: state.refreshToken,
        username: state.username,
        roles: state.roles,
        permissions: state.permissions,
        isSuperuser: state.isSuperuser,
      }),
    },
  ),
);
