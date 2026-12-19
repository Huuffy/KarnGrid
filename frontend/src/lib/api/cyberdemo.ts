/** Cyber demo page: the attack console (simulator), the response briefing (incidents), the ledger and the attack
 * library. Shapes mirror the backend routes. */
import axios from 'axios';

import { http } from './client';
import { API_BASE } from './config';
import type { CyberAlert } from './ops';

export interface DemoCard { target: string; scenario: string; attack: string; narration?: { intro: string; steps: Record<string, { attacker: string; watch: string }> } }

export interface ConsoleState {
  targets?: Record<string, string[]>;
  scenario_status?: string | null;
  steps?: { id: string; at_s: number; started: boolean; done: boolean; techniques?: string[]; devices?: string[] }[];
  hits?: { device_id: string; first: string; step: string; sent: number; refused: number }[];
  telemetry?: Record<string, [number, Record<string, number> | null][]>;
  run_id: string | null;
  scenario?: string;
  command?: string;
  by?: string;
  started?: number;
  lines: string[];
  next: number;
  running: boolean;
  exit?: number | null;
}

export interface CallRow { who: string; role: string; phone?: string | null; email?: string | null; eta_min?: number; distance_km?: number }
export interface LevelCost { name: string; per_hour_inr: number; one_off_inr: number; total_inr: number; telemetry?: string; commands?: string }
export interface Predicted { class: string; detections: number; trusted: number; best_priority: string; by: string[]; techniques: string[] }
export interface AiBrief {
  answer: {
    headline?: string;
    predicted_attack?: { type?: string; stage?: string; why?: string };
    when?: string;
    isolate?: { level?: string; why?: string };
    call_order?: { who: string; why: string }[];
    substitute?: string;
    cost?: string;
    next_steps?: string[];
  };
  model: string;
  input_tokens: number;
  output_tokens: number;
  latency_ms: number;
  created_at: number;
  created_by: string;
  cached: boolean;
}
export interface Brief {
  device: { id: string; name: string | null; class: string; target: string; criticality: number; area: string; vendor: string | null; model: string | null; lon: number; lat: number; internet_exposed: boolean };
  incident: { id: string; title: string; status: string; severity: string; certin_category: number | null; occurred_ist: string | null; detected_ist: string | null; noticed_ist: string | null; certin_due_ist: string | null; certin_due_ts: number | null } | null;
  when: { first_detection_ist: string | null; last_detection_ist: string | null; first_detection_ts: number | null; minutes_ago: number | null; now_ist: string };
  predicted: Predicted[];
  call: CallRow[];
  substitute: { rule: string; items: { device_id: string; name: string | null; class: string; where: string; km: number; lon: number; lat: number }[] };
  route: { name: string | null; type: string; lon: number | null; lat: number | null }[];
  crew: { crew_id: string; road_km: number; eta_min: number } | null;
  isolation_levels: Record<string, LevelCost>;
  cascade: { kind: string; substation: string | null; feeders: number | null; dts: number | null; by_sector: Record<string, number>; sites: { id: string; name: string | null; type: string; sector: string; backup_hours: number | null; lon: number; lat: number }[]; fed_by: { id: string; name: string | null; lon: number; lat: number } | null; downstream: Record<string, number> };
  unstopped: { what: string; per_hour_inr: number; one_off_inr: number; one_off_what: string; horizon_h: number; total_inr: number; consumers: number; basis: string };
  cost_basis: string;
  power_note: string;
  ai: AiBrief | null;
  ai_available: boolean;
  ai_model: string | null;
}

export interface LedgerTx { id: number; kind: string; ref: string; org: string; tx_hash: string; status: string; block: number | null; payload: Record<string, unknown>; created_at: number; confirmed_at: number | null }
export interface LedgerStatus {
  badge: { state: string; label: string; backend?: string; bft?: boolean };
  health?: { online: boolean; block: number; validators_up: number; validators_total: number; chain_id: number; validators: { org: string; up: boolean; block: number }[] };
  deployment?: { chain_key: string; addresses: Record<string, string> };
}

export interface LibraryAttack {
  id: string;
  title: string;
  target: string;
  date: string;
  where: string;
  summary: string;
  impact: string;
  identify: { signal: string; by: string; kind: string }[];
  prevent: { weakness: string; control: string; flag?: string }[];
  mitigate: string[];
  isolation_level?: string;
  certin_category?: number;
  replay?: { scenario: string; why: string };
  exposure_live?: { devices: number; with_weakness: number; flags: string[]; classes: string[] };
  sources?: { title: string; url: string }[];
}

export const cyberDemoApi = {
  launch: async (scenario: string) =>
    (await http.post<{ run_id: string; scenario: string; command: string }>('/simulator/console/run', { scenario })).data,
  console: async (after: number) =>
    (await http.get<ConsoleState>('/simulator/console/latest', { params: { after } })).data,
  stop: async () => (await http.post('/simulator/console/stop')).data,
  brief: async (deviceId: string, since?: number | null) =>
    (await http.get<Brief>(`/incidents/response/brief/${deviceId}`, { params: since ? { since } : {}, timeout: 60000 })).data,
  ai: async (deviceId: string, opts: { since?: number | null; fresh?: boolean } = {}) =>
    (await http.post<AiBrief>(`/incidents/response/brief/${deviceId}/ai`, undefined, { params: { ...(opts.since ? { since: opts.since } : {}), ...(opts.fresh ? { fresh: true } : {}) }, timeout: 90000 })).data,
  alerts: async (deviceId: string) =>
    (await http.get<{ items: CyberAlert[] }>('/sentinel/cyber-alerts', { params: { device_id: deviceId, include_shadow: true, limit: 50 } })).data.items,
  ledgerStatus: async () => (await http.get<LedgerStatus>('/ledger/status')).data,
  ledgerTx: async (limit = 12) => (await http.get<{ items: LedgerTx[] }>('/ledger/tx', { params: { limit } })).data.items,
  anchorNow: async () => (await http.post<Record<string, unknown>>('/ledger/anchor/audit', undefined, { timeout: 90000 })).data,
  library: async () =>
    (await http.get<{ attacks: LibraryAttack[]; live_demo: DemoCard[] }>('/assets/attacks/library', { timeout: 60000 })).data,
};

/**
 * Two-person rule in the demo: the second officer (the state's operator demo account) signs in for this one call only
 * (native token, no cookies, never stored) and approves. The audit log shows two different people.
 */
export async function approveAsSecondOfficer(isolationId: string, area: string | null): Promise<{ approver: string }> {
  const plain = axios.create({ baseURL: API_BASE, timeout: 30000, headers: { 'X-Client': 'native' } });
  const accounts = (await plain.get<{ username: string; password: string; group: string; mfa_required: boolean; scope_code: string }[]>('/identity/auth/demo-accounts')).data;
  const want = area ? `${area.toLowerCase()}.operator` : '';
  const acct = accounts.find((a) => a.username === want && !a.mfa_required)
    ?? accounts.find((a) => a.group === 'act' && !a.mfa_required && a.scope_code === 'IN');
  if (!acct) throw new Error('no second-officer demo account without MFA');
  const tok = (await plain.post<{ access_token: string }>('/identity/auth/login', { username: acct.username, password: acct.password })).data.access_token;
  await plain.post(`/incidents/isolation/${isolationId}/approve`, undefined, { headers: { Authorization: `Bearer ${tok}` } });
  return { approver: acct.username };
}

export interface PlainClass { name: string; what: string; why: string; first: string }
export interface ProofRow {
  seq: number; ts: number; service: string; actor: string; action: string; target: string; outcome: string; detail: string; hash: string;
  seal: { state: 'sealed' | 'pending' | 'mismatch'; note?: string; anchor_id?: number; block?: number | null; tx_hash?: string | null;
    from_seq?: number; to_seq?: number; by?: string | null; attestations?: { org: string; tx_hash: string; block: number | null; status: string }[] };
}

export const explainApi = {
  plain: async () => (await http.get<{ classes: Record<string, PlainClass>; novelty_min: number }>('/sentinel/taxonomy/plain')).data,
  proof: async (keys: string[]) =>
    (await http.get<{ items: ProofRow[]; contract_address?: string; checkpoint_interval_s?: number }>('/ledger/proof', { params: { keys: keys.join(','), limit: 12 } })).data,
  verify: async (seq: number) => (await http.get<{ badge?: { state: string; label: string }; state?: string; label?: string }>(`/ledger/verify/audit/${seq}`, { timeout: 60000 })).data,
};

export type Reading = [number, Record<string, number> | null];
export interface DecoyProfile { touches: number; sources: string[]; protocols: string[]; commands: string[]; command_count: number; techniques: string[]; first: number | null; last: number | null }
export interface DecoyState { deployed: boolean; decoy_id?: string; host?: string; port?: number; protocol?: string; persona?: Record<string, string | null>; deployed_by?: string; deployed_at?: number; profile?: DecoyProfile }
export interface Notice { notification_id: string; alert_id: string; ts: number; channel: string; recipient: string; tier: number; status: string; alert_title?: string; alert_priority?: string }

export const storyApi = {
  preview: async (scenario: string) =>
    (await http.get<{ scenario: string; targets: Record<string, string[]>; telemetry: Record<string, Reading[]> }>('/simulator/console/preview', { params: { scenario } })).data,
  decoy: async (deviceId: string) => (await http.get<DecoyState>(`/decoy/decoy/deployment/${deviceId}`)).data,
  deployDecoy: async (deviceId: string) => (await http.post<DecoyState>('/decoy/decoy/deploy', { device_id: deviceId })).data,
  removeDecoy: async (deviceId: string) => (await http.delete(`/decoy/decoy/deploy/${deviceId}`)).data,
  notices: async (deviceId: string, since?: number | null) =>
    (await http.get<Notice[]>('/sentinel/notifications', { params: { device_id: deviceId, ...(since ? { since } : {}), limit: 20 } })).data,
};
