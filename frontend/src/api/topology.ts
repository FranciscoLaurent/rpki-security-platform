/** 拓扑与地理可视化 API。 */

import { get } from './client';

export interface TopologyNode {
  id: string;
  asn: number;
  label: string;
  alert_count: number;
}

export interface TopologyEdge {
  source: string;
  target: string;
  weight: number;
}

export interface TopologyData {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
}

export interface GeoPoint {
  ip: string;
  lat: number;
  lng: number;
  country: string | null;
  country_code: string | null;
  city: string | null;
  alert_type: string;
  severity: string;
  title: string;
}

export interface GeoAlertsData {
  points: GeoPoint[];
  total: number;
}

export function getASTopology(limit?: number): Promise<TopologyData> {
  const params = limit ? `?limit=${limit}` : '';
  return get<TopologyData>(`/topology/as-topology${params}`);
}

export function getGeoAlerts(limit?: number): Promise<GeoAlertsData> {
  const params = limit ? `?limit=${limit}` : '';
  return get<GeoAlertsData>(`/topology/geo-alerts${params}`);
}
