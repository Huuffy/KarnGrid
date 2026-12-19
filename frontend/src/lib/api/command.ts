/** Command screen data: server-side groupings, CERT-In clocks, approvals, exposure. */
import { http } from './client';

export interface Campaign {
  domain: string;
  canonical_class: string;
  alerts: number;
  devices: number;
  areas: number;
  area_codes: string[];
  worst: 'P1' | 'P2' | 'P3' | 'P4';
  unacked: number;
  first_seen: number;
  last_seen: number;
  title: string;
  sources: string[];
  techniques: string[];
  sample_devices: string[];
}

export interface FailureGroup {
  rule: string;
  domain: string;
  title: string;
  alerts: number;
  areas: number;
  area_codes: string[];
  worst: 'critical' | 'high' | 'medium' | 'low' | 'info';
  oldest: number;
  sla_breached: number;
  dispatched: number;
  sample_devices: string[];
}

export interface Incident {
  id: string;
  title: string;
  status: string;
  certin_category: number | null;
  severity: string;
  region: string | null;
  sldc_code: string | null;
  is_reportable: number;
  is_sabotage: number;
  detected_at: number;
  noticed_at: number | null;
  certin_due_at: number | null;
  certin_reported_at: number | null;
  sabotage_due_at: number | null;
}

export interface KevHit {
  cve: string;
  vendor_project: string;
  product: string;
  vulnerability_name: string;
  date_added: string;
  known_ransomware_campaign_use: string;
  devices: number;
  by_domain: Record<string, number>;
}

export const commandApi = {
  campaigns: async (domain?: string) =>
    (await http.get<{ campaigns: Campaign[]; shadow_open: number; active_window_s: number }>('/sentinel/campaigns', { params: { domain } })).data,
  failures: async (domain?: string) => (await http.get<{ groups: FailureGroup[] }>('/alerts/alerts/groups', { params: { domain } })).data.groups,
  incidents: async () => {
    const d = (await http.get<Incident[] | { items: Incident[] }>('/incidents/incidents', { params: { open: true, limit: 500 } })).data;
    return Array.isArray(d) ? d : d.items;
  },
  kev: async () =>
    (await http.get<{ as_of: string; items: KevHit[] }>('/assets/exposure/new-kev', { timeout: 60000 })).data,
  locate: async (ids: string[]) =>
    (await http.post<{ devices: { device_id: string; lon: number; lat: number; domain: string; class: string; name: string | null }[] }>(
      '/assets/devices/locate', { ids },
    )).data.devices,
  proposals: async () =>
    (await http.get<Array<{ proposal_id: string; kind: string; device_id: string | null; canonical_class: string | null; run_id: string }>>(
      '/judge/judge/proposals',
    )).data,
};
