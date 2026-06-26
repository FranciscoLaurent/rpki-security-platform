import { useState } from 'react';
import { Outlet, useNavigate, useLocation } from 'react-router-dom';
import { Layout as AntLayout, Menu, theme, Avatar, Dropdown, Space } from 'antd';
import type { MenuProps } from 'antd';
import {
  DashboardOutlined,
  AppstoreOutlined,
  SafetyCertificateOutlined,
  GlobalOutlined,
  FileTextOutlined,
  AlertOutlined,
  SettingOutlined,
  LogoutOutlined,
  UserOutlined,
  MenuFoldOutlined,
  MenuUnfoldOutlined,
  PartitionOutlined,
  ClusterOutlined,
  ApiOutlined,
} from '@ant-design/icons';
import { useAuthStore } from '@/stores/auth';

const { Header, Sider, Content } = AntLayout;

/** 侧边栏菜单配置。
 * 菜单 key 与路由路径对齐，点击导航。详情页（如 /prefixes/:id）按前缀高亮父级。 */
const menuItems: MenuProps['items'] = [
  { key: '/dashboard', icon: <DashboardOutlined />, label: '总览' },
  { key: '/prefixes', icon: <PartitionOutlined />, label: 'IP 前缀' },
  { key: '/asns', icon: <ClusterOutlined />, label: 'ASN 管理' },
  { key: '/bgp-peers', icon: <ApiOutlined />, label: 'BGP 邻居' },
  // 资产管理为可展开父菜单，含一致性检查子项
  {
    key: 'assets-group',
    icon: <AppstoreOutlined />,
    label: '资产管理',
    children: [
      { key: '/assets/consistency-check', icon: <AppstoreOutlined />, label: '一致性检查' },
    ],
  },
  { key: '/rpki', icon: <SafetyCertificateOutlined />, label: 'RPKI 管理' },
  { key: '/bgp', icon: <GlobalOutlined />, label: 'BGP 监测' },
  { key: '/roa', icon: <FileTextOutlined />, label: 'ROA 管理' },
  { key: '/alerts', icon: <AlertOutlined />, label: '告警事件' },
  { key: '/settings', icon: <SettingOutlined />, label: '系统设置' },
];

/** 用户下拉菜单配置 */
const userMenuItems: MenuProps['items'] = [
  { key: 'profile', icon: <UserOutlined />, label: '个人中心' },
  { type: 'divider' },
  { key: 'logout', icon: <LogoutOutlined />, label: '退出登录' },
];

/** 根据当前路径计算选中的菜单 key（详情页高亮父级） */
function getSelectedKey(pathname: string): string[] {
  // /prefixes/:id → /prefixes；/asns/:id → /asns；/incidents/:id → /alerts
  const topMatch = pathname.match(/^\/(prefixes|asns|bgp-peers|rpki|bgp|roa|alerts|settings|dashboard)/);
  if (topMatch) return [`/${topMatch[1]}`];
  if (pathname.startsWith('/assets/')) return ['/assets/consistency-check'];
  if (pathname.startsWith('/incidents')) return ['/alerts'];
  return [pathname];
}

function Layout() {
  const [collapsed, setCollapsed] = useState(false);
  const navigate = useNavigate();
  const location = useLocation();
  const {
    token: { colorBgContainer },
  } = theme.useToken();
  // 真实用户名与登出方法
  const username = useAuthStore((s) => s.username);
  const clearAuth = useAuthStore((s) => s.clearAuth);

  /** 处理菜单点击导航 */
  const handleMenuClick: MenuProps['onClick'] = ({ key }) => {
    // 父级菜单（如 assets-group）仅展开不跳转
    if (key.startsWith('/')) {
      navigate(key);
    }
  };

  /** 处理用户菜单点击 */
  const handleUserMenuClick: MenuProps['onClick'] = ({ key }) => {
    if (key === 'logout') {
      clearAuth();
      navigate('/login');
    }
  };

  return (
    <AntLayout style={{ minHeight: '100vh' }}>
      <Sider trigger={null} collapsible collapsed={collapsed} theme="dark">
        <div
          style={{
            height: 48,
            margin: 16,
            color: '#fff',
            fontSize: collapsed ? 14 : 16,
            fontWeight: 600,
            textAlign: 'center',
            lineHeight: '48px',
            whiteSpace: 'nowrap',
            overflow: 'hidden',
          }}
        >
          {collapsed ? 'RPKI' : 'RPKI 安全管理平台'}
        </div>
        <Menu
          theme="dark"
          mode="inline"
          selectedKeys={getSelectedKey(location.pathname)}
          defaultOpenKeys={['assets-group']}
          items={menuItems}
          onClick={handleMenuClick}
        />
      </Sider>
      <AntLayout>
        <Header
          style={{
            padding: '0 16px',
            background: colorBgContainer,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          {/* 折叠按钮 */}
          <div
            style={{ fontSize: 18, cursor: 'pointer' }}
            onClick={() => setCollapsed(!collapsed)}
          >
            {collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
          </div>
          {/* 用户信息（真实用户名） */}
          <Dropdown menu={{ items: userMenuItems, onClick: handleUserMenuClick }} placement="bottomRight">
            <Space style={{ cursor: 'pointer' }}>
              <Avatar icon={<UserOutlined />} />
              <span>{username || '未登录'}</span>
            </Space>
          </Dropdown>
        </Header>
        <Content
          style={{
            margin: 16,
            padding: 24,
            background: colorBgContainer,
            borderRadius: 8,
            minHeight: 280,
            overflow: 'auto',
          }}
        >
          <Outlet />
        </Content>
      </AntLayout>
    </AntLayout>
  );
}

export default Layout;
