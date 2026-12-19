import { createAuthClient } from '../auth/authClient';
import { transport } from '../auth/transport';
import { useSession } from '../../stores/session';
import { API_BASE } from './config';
import type {
  FrequencyDaily,
  FrequencyPulse,
  HierarchyNode,
  SubstationCollection,
} from './types';

/** The one app-wide client: bearer header, single-flight refresh, one retry. */
export const auth = createAuthClient({ baseURL: API_BASE, transport, session: useSession });
export const http = auth.http;

export const assetsApi = {
  hierarchy: async () => (await http.get<HierarchyNode>('/assets/hierarchy')).data,
  pulse: async (hours = 1) =>
    (await http.get<FrequencyPulse>('/assets/frequency/pulse', { params: { hours } })).data,
  daily: async (days: number) =>
    (await http.get<FrequencyDaily>('/assets/frequency/daily', { params: { days } })).data,
  substations: async (minKv: number, limit: number) =>
    (
      await http.get<SubstationCollection>('/assets/substations', {
        params: { min_kv: minKv, limit },
      })
    ).data,
};
