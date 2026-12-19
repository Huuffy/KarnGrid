/**
 * Clients for the operational services behind the gateway: sentinel (cyber alerts), alerts (S7),
 * risk-ml (S9/S15/S28/S29). Shapes mirror the backend responses exactly.
 */
import { http } from './client';

export type Priority = 'P1' | 'P2' | 'P3' | 'P4';

export interface CyberAlert {
  alert_id: string;
  story_id: string;
  ts: number;
  device_id: string | null;
  region: string | null;
  sldc_code: string | null;
  priority: Priority;
  score: number;
  score_parts: Record<string, number>;
  canonical_class: string;
  confidence: number;
  techniques: string[];
  source: string;
  surface: string | null;
  title: string;
  state: string;
  count: number;
  evidence: Record<string, unknown>;
  explain: Record<string, unknown>;
  enrichment: { certin_category?: number; killchain_stage?: string; device?: Record<string, unknown> | null };
  verdict: string | null;
  escalation_level: number;
  next_escalation: number | null;
  notifications?: Array<{ notification_id: string; channel: string; recipient: string; tier: number; status: string; ts: number; acked_at: number | null }>;
  actions?: Array<{ action_id: string; action: string; actor: string; ts: number; status: string }>;
}

export interface Story {
  story_id: string;
  title: string;
  priority: Priority;
  state: string;
  region: string | null;
  sldc_code: string | null;
  first_seen: number;
  last_seen: number;
  stages: string[];
  techniques: string[];
  devices: string[];
  classes: string[];
  alert_count: number;
  reportable: number;
  sabotage: number;
  timeline?: CyberAlert[];
}

export interface CyberMetrics {
  alerts: number;
  open_p1: number;
  open_p2: number;
  mtta_s: number | null;
  fp_rate: number | null;
  truth_episodes: number;
  detected: number;
  detection_rate: number | null;
  mttd_s: number | null;
}

export interface Alert {
  alert_id: string;
  rule: string;
  kind: string;
  device_id: string | null;
  site_id: string | null;
  region: string | null;
  sldc_code: string | null;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  title: string;
  state: string;
  condition_active: number;
  ts_open: number;
  ts_last: number;
  count: number;
  sla_due: number;
  sla_breached: number;
  assignee: string | null;
  incident_id: string | null;
  task_id: string | null;
  parent_id: string | null;
  evidence: string;
}

export interface RiskRow {
  device_id: string;
  class: string;
  sldc_code: string;
  region: string;
  site_id: string;
  score: number;
  rag: 'green' | 'amber' | 'red';
  likelihood: number;
  impact: number;
  chokepoint: number;
  kev: boolean;
  internet_exposed: boolean;
}

export interface Explain {
  device_id: string;
  score: number;
  rag: string;
  likelihood: number;
  likelihood_own: number;
  likelihood_inherited: number;
  impact: number;
  chokepoint: number;
  factors: Array<{ factor: string; share: number; p: number; why: string }>;
  method: string;
}

export interface WhatIfResult {
  fixes: string[];
  devices: string[];
  entity: Array<{ device_id: string; before: number; after: number }>;
  risk_removed_entity: number;
  risk_removed_scope: number;
  risk_removed_total: number;
  most_changed: Array<{ device_id: string; delta: number }>;
}

export interface AttackPath {
  source: string;
  target: string;
  nodes: string[];
  edges: Array<{ src: string; dst: string; p: number; kind: string }>;
  probability: number;
}

export interface Forecast {
  scope: string;
  unit: string;
  source: string;
  data_until: string;
  method: string;
  points: Array<{ ts: string; p10: number; p50: number; p90: number }>;
}

export interface Diversion {
  plan_id: string;
  status: string;
  stage1_unserved_mw: number;
  stage2_transfer_mw: number;
  flows: Array<{ from: string; to: string; mw: number; capacity_mw_estimated: number; loading_pct: number | null }>;
  unserved_by_state: Record<string, number>;
  shed_plan?: Array<{ state: string; shed_mw: number; n_feeders: number; protected_feeders_skipped: number; uncovered_mw: number }>;
  network_check: string;
  baseline_source: string;
}

export interface ModelCard {
  name: string;
  title: string | null;
  status: string | null;
  version: string | null;
  gate_pass: boolean | null;
  gates: Array<{ metric: string; op: string; target: number; value: number | null; pass: boolean | null; detail?: string }>;
  provenance: unknown;
  datasets: unknown;
  card: string | null;
  loaded_in_risk_ml: string;
}

export const sentinelApi = {
  alerts: async (params: { state?: string; priority?: string; limit?: number; domain?: string } = {}) =>
    (await http.get<{ items: CyberAlert[] }>('/sentinel/cyber-alerts', { params })).data.items,
  alert: async (id: string) => (await http.get<CyberAlert>(`/sentinel/cyber-alerts/${id}`)).data,
  act: async (id: string, action: 'ack' | 'assign' | 'escalate' | 'resolve', note?: string) =>
    (await http.post<CyberAlert>(`/sentinel/cyber-alerts/${id}/${action}`, note ? { note } : undefined)).data,
  verdict: async (id: string, verdict: string, corrected_class?: string) =>
    (await http.post<CyberAlert>(`/sentinel/cyber-alerts/${id}/verdict`, { verdict, corrected_class })).data,
  quarantine: async (id: string) => (await http.post(`/sentinel/cyber-alerts/${id}/actions/quarantine`)).data,
  blockIoc: async (id: string) => (await http.post(`/sentinel/cyber-alerts/${id}/actions/block-ioc`)).data,
  stories: async (domain?: string) => (await http.get<Story[]>('/sentinel/stories', { params: { domain } })).data,
  story: async (id: string) => (await http.get<Story>(`/sentinel/stories/${id}`)).data,
  metrics: async () => (await http.get<CyberMetrics>('/sentinel/metrics')).data,
  coverage: async () =>
    (await http.get<{ techniques: number; covered_by_rules: string[]; seen: string[]; coverage_pct: number | null; ml: string }>(
      '/sentinel/coverage',
    )).data,
  health: async () =>
    (await http.get<{ rules: number; iocs: number; ml: string; devices: number; areas_reporting: number }>('/sentinel/health/detection')).data,
};

export const alertsApi = {
  list: async (params: { state?: string; severity?: string; limit?: number; domain?: string; rule?: string; sldc_code?: string } = {}) =>
    (await http.get<{ items: Alert[] }>('/alerts/alerts', { params })).data.items,
  get: async (id: string) => (await http.get<Alert & { reviews: unknown[]; children: unknown[] }>(`/alerts/alerts/${id}`)).data,
  act: async (id: string, action: string, note?: string) =>
    (await http.post<Alert>(`/alerts/alerts/${id}/${action}`, note ? { note } : undefined)).data,
  dispatch: async (id: string) => (await http.post(`/alerts/alerts/${id}/dispatch`)).data,
  stats: async () =>
    (await http.get<{ by_state_severity: Array<{ state: string; severity: string; n: number }>; sla_breached_open: number }>(
      '/alerts/alerts/stats',
    )).data,
};

export const riskApi = {
  top: async (limit = 25, cls?: string) =>
    (await http.get<{ items: RiskRow[]; method: string | null; chokepoints_computed_at: number | null }>('/risk_ml/risk/top', {
      params: { limit, class: cls },
    })).data,
  summary: async () =>
    (await http.get<{ devices: number; mean: number; p90: number; red: number; amber: number; kev_devices: number; exposed_devices: number;
      max_by_area: Record<string, number> }>('/risk_ml/risk/summary')).data,
  explain: async (id: string) => (await http.get<Explain>(`/risk_ml/risk/${id}/explain`)).data,
  recommendations: async (id: string) =>
    (await http.get<{ fixes: Array<{ device_id: string; is_upstream_chokepoint: boolean; fix: string; risk_removed: number; cost: number; value: number }>;
      vendor_remediations: Array<{ cve: string; category: string; details: string; url: string }> }>(`/risk_ml/risk/${id}/recommendations`)).data,
  whatIf: async (device_ids: string[], fixes: string[]) =>
    (await http.post<WhatIfResult>('/risk_ml/risk/what-if', { device_ids, fixes })).data,
  apply: async (id: string, fixes: string[]) => (await http.post(`/risk_ml/risk/${id}/apply`, { fixes })).data,
  paths: async (target?: string) =>
    (await http.get<{ paths: AttackPath[]; method: string }>('/risk_ml/paths', { params: { target, k: 3 } })).data,
  blast: async (id: string) =>
    (await http.get<{ mw_lost_estimated: number | null; essential_sites: number; lost_immediately: number;
      timeline: Array<{ t_hours: number; name: string; sector: string; kind: string }>; method: string }>(`/risk_ml/blast-radius/${id}`)).data,
  forecast: async () => (await http.get<Forecast>('/risk_ml/forecast', { params: { horizon: '48h' } })).data,
  diversion: async (shocks_mw: Record<string, number>) => (await http.post<Diversion>('/risk_ml/diversion', { shocks_mw })).data,
  approve: async (planId: string) => (await http.post(`/risk_ml/diversion/${planId}/approve`)).data,
  models: async () => (await http.get<{ models: ModelCard[]; risk_method: string | null }>('/risk_ml/risk/models')).data,
};

export const identityApi = {
  wsTicket: async () => (await http.post<{ ticket: string; expires_in: number }>('/identity/auth/ws-ticket')).data.ticket,
  stepUp: async (body: { password?: string; code?: string }) =>
    (await http.post<{ access_token: string; expires_in: number }>('/identity/auth/step-up', body)).data,
};
