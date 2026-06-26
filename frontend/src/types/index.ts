/** 通用 API 响应结构 */
export interface ApiResponse<T = unknown> {
  code: number;
  message: string;
  data: T;
}

/** 分页响应结构 */
export interface PaginatedResponse<T = unknown> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
}

/** 角色信息 */
export interface Role {
  id: number;
  name: string;
  code: string;
  permissions: string[];
}

/** 用户信息（来自 /auth/me） */
export interface User {
  id: number;
  email: string;
  username: string;
  full_name: string | null;
  is_active: boolean;
  is_superuser: boolean;
  roles: Role[];
  created_at: string;
  must_change_password: boolean;
}

/** 登录请求参数 */
export interface LoginParams {
  username: string;
  password: string;
}

/** 令牌响应（登录/刷新） */
export interface TokenInfo {
  access_token: string;
  token_type: string;
  /** 访问令牌有效期（秒） */
  expires_in?: number;
  /** 刷新令牌，用于 401 静默续期 */
  refresh_token: string;
  /** 是否需要修改密码 */
  must_change_password?: boolean;
}
