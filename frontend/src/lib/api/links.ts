/** Connection links (assets /links) and what isolating a device does (incidents /isolation/impact). Shapes mirror the backend. */
import { http } from './client';

/** Where a layer's lines meet: a control centre (city ICCC, SLDC SCADA, AMI head-end) or a feeding substation. */
export interface LinkHub { id: string; name: string; class: string; lon: number; lat: number; links: number }

export interface LinkLayer {
  key: string;
  kind: 'grid_lines' | 'supply' | 'control' | 'remote_access';
  group: string;
  label: string;
  hue: string | null;
  default_on: boolean;
  edges: number;
  segments: number;
  explain: string;
}

export interface ImpactNode {
  id: string;
  name: string | null;
  type: string;
  target: string | null;
  lon: number | null;
  lat: number | null;
  sector?: string;
  backup_hours?: number;
  voltage_kv?: number;
}

export interface ImpactLink { kind: string; label: string | null; via: 'device' | 'site'; direction: 'in' | 'out'; other: ImpactNode }

export interface LevelImpact {
  name: string;
  telemetry: string;
  commands: string;
  readings_lost_per_hour: number;
  devices_losing_path: number;
  devices_losing_control: number;
  per_hour: { what: string; inr: number; units?: number; unit?: string }[];
  per_hour_inr: number;
  one_off: { what: string; inr: number }[];
  one_off_inr: number;
}

export interface Impact {
  device: ImpactNode & { class: string; criticality: number | null; sldc_code: string | null };
  links: ImpactLink[];
  links_total: number;
  is_control_point: boolean;
  route: ImpactNode[];
  site: {
    id: string;
    kind?: 'substation' | 'essential_site';
    feeders?: number;
    dts?: number;
    dt_kva?: number | null;
    fed_by?: ImpactNode | null;
    links: ImpactLink[];
    fed_by_sector: Record<string, number>;
    fed_lowest_backup: ImpactNode[];
  };
  downstream: { total: number; by_class: Record<string, number>; consumers: number; capped: boolean; sample: { id: string; type: string; lon: number; lat: number; target: string }[] };
  substitutes: { device_id: string; name: string | null; class: string; site_id: string; lon: number; lat: number; km: number; where: string }[];
  substitute_rule: 'same_site' | 'nearby' | 'none';
  crew: { crew_id: string; road_km: number; eta_min: number } | null;
  levels: Record<string, LevelImpact>;
  cost_so_far: { id: string; level: string; hours: number; inr: number } | null;
  cost_basis: string;
  currency: string;
  power: string;
}

export const linksApi = {
  layers: async () => (await http.get<{ provenance: string; layers: LinkLayer[] }>('/assets/links/layers', { timeout: 60000 })).data,
  layer: async (key: string) =>
    (await http.get<LinkLayer & { coords: number[]; hubs?: LinkHub[] }>('/assets/links', { params: { layer: key }, timeout: 60000 })).data,
  impact: async (deviceId: string) => (await http.get<Impact>(`/incidents/isolation/impact/${deviceId}`, { timeout: 60000 })).data,
};
