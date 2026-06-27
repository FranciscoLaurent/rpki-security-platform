// 告警地理分布页面：用 ECharts geo + scatter 渲染告警来源地理位置
import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import ReactECharts from 'echarts-for-react';
import { Card, Empty, Spin } from 'antd';
import PageContainer from '@/components/PageContainer';
import { getGeoAlerts, type GeoPoint } from '@/api/topology';

/** 严重等级 → 颜色 */
const SEVERITY_COLOR: Record<string, string> = {
  P0: '#ff4d4f',
  P1: '#fa8c16',
  P2: '#faad14',
  P3: '#1677ff',
  P4: '#52c41a',
};

export default function GeoMap() {
  const { data, isLoading } = useQuery({
    queryKey: ['geo-alerts'],
    queryFn: () => getGeoAlerts(200),
  });

  const option = useMemo(() => {
    if (!data?.points) return {};
    const points = data.points as GeoPoint[];
    return {
      title: { text: '告警地理分布', left: 'center' },
      tooltip: {
        trigger: 'item',
        formatter: (p: { data: GeoPoint }) =>
          `${p.data.country ?? ''} ${p.data.city ?? ''}<br/>${p.data.title}<br/>[${p.data.severity}] ${p.data.alert_type}`,
      },
      geo: {
        map: 'world',
        roam: true,
        silent: false,
        itemStyle: { areaColor: '#e7e7e7', borderColor: '#fff' },
      },
      series: [
        {
          name: '告警',
          type: 'scatter',
          coordinateSystem: 'geo',
          data: points.map((p) => ({
            name: p.title,
            value: [p.lng, p.lat, 1],
            ...p,
          })),
          symbolSize: 12,
          itemStyle: {
            color: (params: { data: GeoPoint }) =>
              SEVERITY_COLOR[params.data.severity] ?? '#1677ff',
          },
        },
      ],
    };
  }, [data]);

  return (
    <PageContainer title="地理分布" subtitle="告警来源地理位置分布（基于 MaxMind GeoLite2）">
      <Card>
        {isLoading ? (
          <Spin tip="加载地理数据..." />
        ) : !data || data.points.length === 0 ? (
          <Empty description="暂无地理数据（需配置 GeoIP 数据库且有告警带前缀）" />
        ) : (
          <ReactECharts option={option} style={{ height: 600 }} />
        )}
      </Card>
    </PageContainer>
  );
}
