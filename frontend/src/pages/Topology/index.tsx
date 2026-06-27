// AS 拓扑可视化页面：用 reactflow 渲染告警 AS_PATH 构建的关系图
import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import ReactFlow, { Background, Controls, type Node, type Edge } from 'reactflow';
import 'reactflow/dist/style.css';
import { Card, Empty, Spin } from 'antd';
import PageContainer from '@/components/PageContainer';
import { getASTopology, type TopologyNode } from '@/api/topology';

/** 按告警数映射节点大小 */
function nodeSize(alertCount: number): number {
  return Math.min(20 + alertCount * 4, 60);
}

export default function Topology() {
  const { data, isLoading } = useQuery({
    queryKey: ['as-topology'],
    queryFn: () => getASTopology(200),
  });

  const nodes: Node[] = useMemo(() => {
    if (!data?.nodes) return [];
    return data.nodes.map((n: TopologyNode, idx: number) => ({
      id: n.id,
      data: { label: `${n.label}\n(${n.alert_count})` },
      position: {
        // 圆形布局
        x: 250 + 200 * Math.cos((2 * Math.PI * idx) / data.nodes.length),
        y: 250 + 200 * Math.sin((2 * Math.PI * idx) / data.nodes.length),
      },
      style: {
        width: nodeSize(n.alert_count),
        height: nodeSize(n.alert_count),
        borderRadius: '50%',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        fontSize: 10,
        background: '#1677ff',
        color: '#fff',
      },
    }));
  }, [data]);

  const edges: Edge[] = useMemo(() => {
    if (!data?.edges) return [];
    return data.edges.map((e, idx) => ({
      id: `e-${idx}`,
      source: e.source,
      target: e.target,
      style: { strokeWidth: Math.min(1 + e.weight, 6) },
    }));
  }, [data]);

  return (
    <PageContainer title="AS 拓扑" subtitle="基于最近告警 AS_PATH 构建的 AS 关系图">
      <Card>
        {isLoading ? (
          <Spin tip="加载拓扑数据..." />
        ) : !data || data.nodes.length === 0 ? (
          <Empty description="暂无拓扑数据（需有告警带 AS_PATH）" />
        ) : (
          <div style={{ height: 600 }}>
            <ReactFlow nodes={nodes} edges={edges} fitView>
              <Background />
              <Controls />
            </ReactFlow>
          </div>
        )}
      </Card>
    </PageContainer>
  );
}
