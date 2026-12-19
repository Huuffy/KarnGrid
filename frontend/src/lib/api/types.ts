/** Wire types for the Karna gateway (identity + assets). Mirrors the backend contract exactly. */

export type PermissionGroup = 'admin' | 'act' | 'field' | 'audit';
export type ScopeLevel = 'national' | 'region' | 'area';
export type RagStatus = 'green' | 'amber' | 'red' | 'grey';
export type Provenance = 'live' | 'historical' | 'replayed' | 'simulated' | 'inferred';

export interface AuthConfig {
  env: string;
  demo_accounts_enabled: boolean;
}

export interface DemoAccount {
  username: string;
  display_name: string;
  group: PermissionGroup;
  scope_level: ScopeLevel;
  scope_code: string;
  region: string | null;
  password: string;
  mfa_required: boolean;
  totp_uri: string | null;
}

export interface UserScope {
  level: ScopeLevel;
  code: string;
  region: string | null;
}

export interface User {
  username: string;
  display_name: string;
  group: PermissionGroup;
  permissions: string[];
  scope: UserScope;
}

export interface LoginOk {
  status: 'ok';
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  user: User;
  /** native clients only (X-Client: native) */
  refresh_token?: string;
}

export interface MfaRequired {
  status: 'mfa_required';
  mfa_token: string;
}

export type LoginResponse = LoginOk | MfaRequired;

export interface RefreshResponse {
  access_token: string;
  expires_in: number;
  refresh_token?: string;
}

export interface HierarchyNode {
  id: string;
  level: 'nldc' | 'rldc' | 'sldc' | 'discom' | string;
  name: string;
  code?: string | null;
  lat: number | null;
  lon: number | null;
  rag: RagStatus;
  rag_reason?: string;
  counts?: Record<string, number>;
  children: HierarchyNode[];
}

export interface FrequencyPulse {
  provenance: Provenance;
  source_day?: string;
  band: [number, number];
  /** [ISO timestamp with +05:30, Hz] */
  points: [string, number][];
}

export interface FrequencyDailyRow {
  date: string;
  avg_hz: number | null;
  pct_in_band: number | null;
  fvi: number | null;
}

export interface FrequencyDaily {
  provenance: Provenance;
  source?: string;
  rows: FrequencyDailyRow[];
}

export interface SubstationProps {
  id: string;
  name: string | null;
  voltage_kv: number | null;
  voltage_band: string | null;
  owner: string | null;
  sldc_code: string | null;
  region: string | null;
}

export interface SubstationCollection {
  type: 'FeatureCollection';
  provenance?: Provenance;
  features: {
    type: 'Feature';
    id: string;
    geometry: { type: 'Point'; coordinates: [number, number] };
    properties: SubstationProps;
  }[];
}
