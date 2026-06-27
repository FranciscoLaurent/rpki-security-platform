/** i18n 国际化配置。
 *
 * 中英文双语，按 store 里的 locale 切换。仅配置常用导航/按钮文案，
 * 业务页面文案保持中文（后续可逐步补全）。
 */

import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';

const resources = {
  'zh-CN': {
    translation: {
      nav: {
        dashboard: '总览',
        prefixes: 'IP 前缀',
        asns: 'ASN 管理',
        bgpPeers: 'BGP 邻居',
        assets: '资产管理',
        rpki: 'RPKI 管理',
        bgp: 'BGP 监测',
        roa: 'ROA 管理',
        alerts: '告警事件',
        topology: 'AS 拓扑',
        geoMap: '地理分布',
        settings: '系统设置',
      },
      common: {
        logout: '退出登录',
        profile: '个人中心',
        theme: '主题',
        language: '语言',
        light: '亮色',
        dark: '暗色',
      },
    },
  },
  'en-US': {
    translation: {
      nav: {
        dashboard: 'Dashboard',
        prefixes: 'IP Prefixes',
        asns: 'ASN Management',
        bgpPeers: 'BGP Peers',
        assets: 'Assets',
        rpki: 'RPKI',
        bgp: 'BGP Monitor',
        roa: 'ROA',
        alerts: 'Alerts',
        topology: 'AS Topology',
        geoMap: 'Geo Map',
        settings: 'Settings',
      },
      common: {
        logout: 'Logout',
        profile: 'Profile',
        theme: 'Theme',
        language: 'Language',
        light: 'Light',
        dark: 'Dark',
      },
    },
  },
};

void i18n.use(initReactI18next).init({
  resources,
  lng: 'zh-CN',
  fallbackLng: 'zh-CN',
  interpolation: { escapeValue: false },
});

export default i18n;
