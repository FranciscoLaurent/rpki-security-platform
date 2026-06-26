import { useEffect } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { useAuthStore } from '@/stores/auth';
import { authApi } from '@/api';

interface RequireAuthProps {
  children: React.ReactNode;
  /** 进入该路由所需的权限编码；超级管理员自动通过 */
  requiredPermission?: string;
  /** 是否仅超级管理员可访问 */
  requireSuperuser?: boolean;
}

/** 路由守卫：保护需要登录才能访问的路由，并按需做权限/超管校验 */
function RequireAuth({ children, requiredPermission, requireSuperuser }: RequireAuthProps) {
  const token = useAuthStore((state) => state.token);
  const isSuperuser = useAuthStore((state) => state.isSuperuser);
  const permissions = useAuthStore((state) => state.permissions);
  const userLoaded = useAuthStore((state) => state.userLoaded);
  const setUser = useAuthStore((state) => state.setUser);
  const location = useLocation();

  // 已登录但尚未加载用户权限信息（如页面刷新后）时，拉取 /auth/me 填充角色与权限
  useEffect(() => {
    if (!token || userLoaded) return;
    let cancelled = false;
    authApi
      .me()
      .then((user) => {
        if (cancelled) return;
        setUser({
          roles: user.roles,
          permissions: user.roles.flatMap((r) => r.permissions),
          isSuperuser: user.is_superuser,
        });
      })
      .catch(() => {
        // 401 由响应拦截器处理（尝试刷新或登出）；其他错误忽略，保留已有权限态
      });
    return () => {
      cancelled = true;
    };
  }, [token, userLoaded, setUser]);

  // 未登录：跳转登录页，并在登录后回到原页面
  if (!token) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  // 超管校验
  if (requireSuperuser && !isSuperuser) {
    return <Navigate to="/dashboard" replace />;
  }

  // 权限校验（超管自动放行）
  if (requiredPermission && !isSuperuser && !permissions.includes(requiredPermission)) {
    return <Navigate to="/dashboard" replace />;
  }

  return <>{children}</>;
}

export default RequireAuth;
