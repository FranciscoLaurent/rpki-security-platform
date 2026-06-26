import { useState } from 'react';
import { Card, Form, Input, Button, Typography, message } from 'antd';
import { UserOutlined, LockOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { useAuthStore } from '@/stores/auth';
import { authApi } from '@/api';
import type { User } from '@/types';

const { Title } = Typography;

/** 登录页 */
function Login() {
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();
  const setTokens = useAuthStore((state) => state.setTokens);
  const setUser = useAuthStore((state) => state.setUser);

  /** 登录后拉取当前用户信息，填充角色/权限/超管标识 */
  const loadUserInfo = async (username: string) => {
    try {
      const me: User = await authApi.me();
      // 聚合所有角色的权限码
      const permissions = Array.from(
        new Set(me.roles.flatMap((r) => r.permissions || [])),
      );
      setUser({
        roles: me.roles.map((r) => ({
          id: r.id,
          name: r.name,
          code: r.code,
          permissions: r.permissions || [],
        })),
        permissions,
        isSuperuser: me.is_superuser,
      });
    } catch {
      // me 拉取失败不阻塞登录，权限降级为空（RequireAuth 会按需重拉）
      void username;
    }
  };

  /** 处理登录提交 */
  const onFinish = async (values: { username: string; password: string }) => {
    setLoading(true);
    try {
      const data = await authApi.login(values);
      // 存双令牌 + 用户名
      setTokens(data.access_token, data.refresh_token);
      useAuthStore.setState({ username: values.username });
      // 拉取用户权限信息
      await loadUserInfo(values.username);
      message.success('登录成功');
      navigate('/dashboard');
    } catch (err: unknown) {
      // axios 拦截器已统一弹出错误消息，这里不再重复
      const detail = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      if (detail) {
        message.error(detail);
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        background: 'linear-gradient(135deg, #1677ff 0%, #0050b3 100%)',
      }}
    >
      <Card style={{ width: 400, boxShadow: '0 4px 12px rgba(0,0,0,0.15)' }}>
        <div style={{ textAlign: 'center', marginBottom: 24 }}>
          <Title level={3} style={{ marginBottom: 4 }}>
            RPKI 网络安全管理平台
          </Title>
          <p style={{ color: '#999' }}>请登录以继续</p>
        </div>
        <Form
          name="login"
          initialValues={{ remember: true }}
          onFinish={onFinish}
          size="large"
        >
          <Form.Item
            name="username"
            rules={[{ required: true, message: '请输入用户名' }]}
          >
            <Input prefix={<UserOutlined />} placeholder="用户名" />
          </Form.Item>
          <Form.Item
            name="password"
            rules={[{ required: true, message: '请输入密码' }]}
          >
            <Input.Password prefix={<LockOutlined />} placeholder="密码" />
          </Form.Item>
          <Form.Item>
            <Button type="primary" htmlType="submit" block loading={loading}>
              登录
            </Button>
          </Form.Item>
        </Form>
      </Card>
    </div>
  );
}

export default Login;
