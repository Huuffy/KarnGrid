/** S31 asset register (assets service) and asset isolation L1-L4 (incidents service). Shapes mirror the backend. */
import { http } from './client';

export interface RegisterRow {
  device_id: string;
  domain: string;
  class: string;
  name: string | null;
  site_type: string;
  site_id: string;
  region: string;
  sldc_code: string;
  lon: number;
  lat: number;
  criticality: number;
  purdue_level: number | null;
  network_zone: string | null;
  vendor: string | null;
  model: string | null;
  firmware_version: string | null;
  firmware_signed: boolean | null;
  patch_lag_days: number | null;
  eol: boolean | null;
  protocols: string | null;
  insecure_protocol_count: number | null;
  internet_exposed: boolean | null;
  default_creds_changed: boolean | null;
  vendor_remote_access: boolean | null;
  country_of_origin: string | null;
  prior_reference_country: boolean | null;
  iec62443_certified: boolean | null;
  sbom_available: boolean | null;
  cve_count: number;
  responsible_crew_id: string | null;
  live: boolean;
  kev: boolean;
  isolation: string | null;
}

export interface Facets {
  classes: Array<Record<string, number | string>>;
  domains: Record<string, Record<string, number>>;
  kev_devices: number;
  isolated: number;
  labels: Record<string, string>;
  provenance: Record<string, string>;
}

export interface IsolationLevel {
  name: string;
  action: string;
  telemetry: string;
  commands: string;
  lateral_movement: string;
  adapter?: string;
  dispatch?: boolean;
}

export interface IsolationPreview {
  device: Record<string, unknown>;
  levels: Record<string, IsolationLevel>;
  safety_note: string;
  two_person: boolean;
  connected: { links: number; upstream: string[]; downstream: string[] };
  current: { id: string; level: string } | null;
}

export interface Isolation {
  id: string;
  device_id: string;
  level: string;
  state: 'pending_approval' | 'active' | 'released' | 'rejected' | 'failed';
  reason: string;
  requested_by: string;
  approved_by: string | null;
  released_by: string | null;
  ts_requested: number;
  ts_active: number | null;
  release_due: number | null;
  ts_released: number | null;
  criticality: number | null;
  device_class: string | null;
  sldc_code: string | null;
  effects: Record<string, unknown>;
}

export type SiteCause = 'attack_confirmed' | 'false_alarm' | 'equipment_fault' | 'inconclusive';
export interface SiteReport { cause: SiteCause; findings: string; actions_taken: string; verified_clean: boolean; crew_id?: string }
export interface SiteReportRow extends SiteReport { report_id: string; reporter: string; ts: number; outcome: 'released' | 'kept_isolated'; downtime_s: number | null }

export interface RegisterQuery {
  domain?: string;
  q?: string;
  flag?: string[];
  sort?: string;
  limit?: number;
  offset?: number;
  class?: string;
  sldc?: string;
  region?: string;
  vendor?: string;
  model?: string;
  min_cves?: number;
  max_cves?: number;
  crit?: number;
  isolated?: boolean;
}

export interface RegisterOptions {
  classes: { value: string; n: number }[];
  areas: { value: string; region: string; n: number }[];
  regions: { value: string; n: number }[];
  vendors: { value: string; n: number }[];
  site_types: { value: string; n: number }[];
  criticality: { value: number; n: number }[];
}

const qs = (p: RegisterQuery) => ({ params: p, paramsSerializer: { indexes: null } });

export const registerApi = {
  list: async (p: RegisterQuery) =>
    (await http.get<{ total: number; offset: number; items: RegisterRow[]; provenance: Record<string, string> }>('/assets/register', qs(p))).data,
  options: async (domain?: string) =>
    (await http.get<RegisterOptions>('/assets/register/options', { params: { domain }, timeout: 60000 })).data,
  facets: async (domain?: string) => (await http.get<Facets>('/assets/register/facets', { params: { domain }, timeout: 60000 })).data,
  one: async (id: string) =>
    (await http.get<{ device: RegisterRow & Record<string, unknown>; cves: Array<{ cve: string; cvss_v3_base: number | null; kev: boolean; advisory_id: string; via: string }>; crew: Record<string, unknown> | null; provenance: Record<string, string> }>(
      `/assets/register/${id}`,
    )).data,
  exportCsv: async (p: RegisterQuery) => (await http.get<string>('/assets/register/export.csv', { ...qs(p), responseType: 'text' as const })).data,
};

export const isolationApi = {
  preview: async (id: string) => (await http.get<IsolationPreview>(`/incidents/isolation/preview/${id}`)).data,
  list: async (state?: string) => (await http.get<Isolation[]>('/incidents/isolation', { params: { state, limit: 100 } })).data,
  request: async (body: { device_id: string; level: string; reason: string; ttl_s?: number; alert_id?: string }) =>
    (await http.post<Isolation>('/incidents/isolation', body)).data,
  approve: async (id: string) => (await http.post<Isolation>(`/incidents/isolation/${id}/approve`)).data,
  reject: async (id: string, note = '') => (await http.post<Isolation>(`/incidents/isolation/${id}/reject`, { note })).data,
  /** Field / remote team on site: verified clean releases the isolation; anything else keeps it. */
  /** Administrators only (step-up): release without a site report, with a written reason. */
  adminRelease: async (id: string, reason: string) => (await http.post<Isolation & { site_reports: SiteReportRow[] }>(`/incidents/isolation/${id}/admin-release`, { reason })).data,
  siteReport: async (id: string, body: SiteReport) => (await http.post<Isolation & { site_reports: SiteReportRow[] }>(`/incidents/isolation/${id}/site-report`, body)).data,
  get: async (id: string) => (await http.get<Isolation & { site_reports: SiteReportRow[] }>(`/incidents/isolation/${id}`)).data,
};
