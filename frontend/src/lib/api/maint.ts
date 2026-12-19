/** Maintenance service (S6 / S13): work orders, Gantt, plans, crews. */
import type { GanttLane } from '../../components/charts/Gantt';
import { http } from './client';

export interface WorkOrder {
  id: string;
  kind: 'scheduled' | 'predictive' | 'incident';
  title: string;
  plan_id: string | null;
  device_id: string | null;
  device_class: string | null;
  site_id: string | null;
  region: string | null;
  sldc_code: string | null;
  crew_id: string | null;
  priority: string;
  start: number | null;
  end: number | null;
  due: number | null;
  status: string;
  source: string;
  alert_id: string | null;
  incident_id: string | null;
  route: { label: string; distance_km: number; duration_min: number; reason?: string } | null;
  created_at: number;
  overdue: boolean;
  sla_seconds_left: number | null;
}
export interface Plan { id: string; name: string; device_classes: string[]; interval_days: number; duration_h: number; skill: string; checklist: string[] }

export const maintApi = {
  summary: async () =>
    (await http.get<{ open: number; overdue: number; due_7d: number; predictive_proposed: number; by_kind: Record<string, number>; done_30d: number }>(
      '/maintenance/summary')).data,
  gantt: async (from?: string, to?: string) =>
    (await http.get<{ from: string; to: string; lanes: GanttLane[] }>('/maintenance/gantt', { params: { from, to } })).data,
  items: async (state: 'open' | 'overdue' | 'done' | 'all' = 'open', limit = 500) =>
    (await http.get<WorkOrder[]>('/maintenance/items', { params: { state, limit } })).data,
  plans: async () => (await http.get<{ plans: Plan[]; class_skills: Record<string, string> }>('/maintenance/plans')).data,
  generate: async (planId: string, siteId: string, start: string, crewId?: string) =>
    (await http.post<WorkOrder[]>(`/maintenance/plans/${planId}/generate`, { site_id: siteId, start, crew_id: crewId })).data,
  dispatch: async (id: string) => (await http.post<WorkOrder>(`/maintenance/items/${id}/dispatch`)).data,
  cancel: async (id: string, reason: string) => (await http.post<WorkOrder>(`/maintenance/items/${id}/cancel`, { reason })).data,
};
