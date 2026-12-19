/** Hierarchy drill-down: NLDC → RLDC → SLDC → owner → org unit → site → device. */
import { http } from './client';
import type { GanttLane } from '../../components/charts/Gantt';
import type { Alert, CyberAlert, RiskRow } from './ops';

export interface Person { person_id: string; person_name: string; designation: string; shift: string; phone?: string; phone_masked?: string; phone_revealed?: boolean }
export interface CrewDetail {
  crew_id: string; org_unit_id: string; skills: string[]; sldc_code: string; base: [number, number];
  base_place: { name: string; place: string } | null;
  org_chain: Array<{ org_unit_id: string; owner: string; owner_kind: string; level: string; name: string; town: string }>;
  owner_kind: string | null; roster: Person[]; open_tasks: number | unknown[];
}
export interface Contacts {
  asset_id: string;
  crews: Array<{ crew_id: string; distance_km: number; eta_min_estimated: number; skills: string; responsible: boolean;
    org_unit: { owner: string; level: string; name: string; town: string } | null; people: Person[] }>;
}

export type Rag = 'red' | 'amber' | 'green' | 'grey';
export type Level = 'nldc' | 'rldc' | 'sldc' | 'owner' | 'circle' | 'division' | 'subdivision' | 'maintenance_unit' | 'site' | 'device';

export interface HierChild {
  id: string;
  level: Level;
  name: string;
  code?: string;
  lon: number | null;
  lat: number | null;
  devices: number;
  live: number | boolean;
  reporting?: number;
  red?: number;
  amber?: number;
  open_alerts?: number;
  rag: Rag;
  rag_reason?: string;
  owner_kind?: string;
  site_type?: string;
  town?: string;
  states?: string[];
  // device rows (site level)
  device_id?: string;
  class?: string;
  domain?: string;
  criticality?: number;
  vendor?: string;
  model?: string;
}

export interface HotDevice {
  device_id: string;
  name: string;
  class: string;
  rag: Rag;
  lon: number;
  lat: number;
  criticality: number;
  open_alerts: number;
}

export interface HierNode {
  node: HierChild & { children_count?: number; site_id?: string };
  breadcrumb: { id: string; name: string; level: Level }[];
  children: HierChild[];
  children_level: Level | null;
  area: string | null;
  region: string | null;
  states?: string[] | null;
  areas?: Array<{ code: string; name: string; rag: Rag; red?: number; amber?: number; reporting?: number; devices: number; live: number }>;
  bbox?: [number, number, number, number] | null;
  hot?: HotDevice[];
  hot_total?: number;
  rag_available: boolean;
  evaluated_at: number;
}

export const LEVEL_LABEL: Record<string, string> = {
  nldc: 'National', rldc: 'Region', sldc: 'State control area', owner: 'Owner', circle: 'Circle', division: 'Division',
  subdivision: 'Sub-division', maintenance_unit: 'Maintenance unit', site: 'Site', device: 'Device',
};

export const hierApi = {
  node: async (id: string) => (await http.get<HierNode>(`/assets/hier/${encodeURIComponent(id)}`, { timeout: 30000 })).data,
  devices: async (id: string, ids = true) =>
    (await http.get<{ node_id: string; area: string; devices: number; device_ids: string[]; crew_ids: string[];
      crews: { crew_id: string; devices: number }[] }>(`/assets/hier-devices/${encodeURIComponent(id)}`, { params: { ids } })).data,
  alertsFor: async (deviceIds: string[], limit = 200, domain?: string) =>
    (await http.post<{ items: Alert[]; total: number; by_severity: Record<string, number> }>('/alerts/alerts/query',
      { device_ids: deviceIds, limit, domain })).data,
  cyberWhere: async (params: { region?: string; sldc_code?: string; device_id?: string; domain?: string; limit?: number }) =>
    (await http.get<{ items: CyberAlert[] }>('/sentinel/cyber-alerts', { params: { state: 'open', limit: 300, ...params } })).data.items,
  riskTop: async (params: { sldc_code?: string; region?: string; limit?: number }) =>
    (await http.get<{ items: RiskRow[]; method: string | null }>('/risk_ml/risk/top', { params: { limit: 200, ...params } })).data,
  gantt: async () => (await http.get<{ from: string; to: string; lanes: GanttLane[] }>('/maintenance/gantt')).data,
  crew: async (id: string) => (await http.get<CrewDetail>(`/maintenance/crews/${id}`)).data,
  contacts: async (assetId: string) => (await http.get<Contacts>(`/assets/contacts/${encodeURIComponent(assetId)}`)).data,
  register: async (id: string) => (await http.get<{ device: Record<string, unknown>; cves: Array<{ cve: string; cvss_v3_base: number | null; kev: boolean; advisory_id: string; vex_status: string | null }>;
    crew: Record<string, unknown> | null }>(`/assets/register/${encodeURIComponent(id)}`)).data,
  topology: async (id: string) =>
    (await http.get<{ nodes: string[]; edges: Array<{ edge_id: string; kind: string; src: string; dst: string; label: string }> }>(`/assets/topology/${encodeURIComponent(id)}`)).data,
  alertsWhere: async (params: { region?: string; sldc_code?: string; device_id?: string; domain?: string; limit?: number }) =>
    (await http.get<{ items: Alert[] }>('/alerts/alerts', { params: { state: 'open', limit: 200, ...params } })).data.items,
};

/** The scope's root node for this user (national → NLDC, region → RLDC:<code>, state → SLDC:<code>). */
export function scopeRoot(scope: { level: string; code: string }): string {
  return scope.level === 'national' ? 'NLDC' : scope.level === 'region' ? `RLDC:${scope.code}` : `SLDC:${scope.code}`;
}
