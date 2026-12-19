import { useSession } from '../../stores/session';
import { useQuery } from '@tanstack/react-query';

import { assetsApi } from '../../lib/api/client';
import {
  MEMORY_DAYS,
  PULSE_TICK_MS,
  WALL_MIN_KV,
  WALL_SUBSTATION_LIMIT,
} from '../../config/thresholds';

export const wallKeys = {
  hierarchy: ['assets', 'hierarchy'] as const,
  pulse: ['assets', 'frequency', 'pulse', 1] as const,
  daily: ['assets', 'frequency', 'daily', MEMORY_DAYS] as const,
  substations: ['assets', 'substations', WALL_MIN_KV, WALL_SUBSTATION_LIMIT] as const,
};

export const useHierarchy = () =>
  useQuery({
    queryKey: wallKeys.hierarchy,
    queryFn: assetsApi.hierarchy,
    staleTime: 60_000,
    refetchInterval: 60_000,
  });

/** Replayed all-India frequency; only for roles with telemetry:read (auditors do not have it). */
export const usePulse = () =>
  useQuery({
    queryKey: wallKeys.pulse,
    queryFn: () => assetsApi.pulse(1),
    enabled: !!useSession.getState().user?.permissions.includes('telemetry:read'),
    refetchInterval: PULSE_TICK_MS,
    refetchIntervalInBackground: false,
  });

export const useDaily = () =>
  useQuery({
    queryKey: wallKeys.daily,
    queryFn: () => assetsApi.daily(MEMORY_DAYS),
    staleTime: 60 * 60_000,
  });

export const useSubstations = () =>
  useQuery({
    queryKey: wallKeys.substations,
    queryFn: () => assetsApi.substations(WALL_MIN_KV, WALL_SUBSTATION_LIMIT),
    staleTime: 10 * 60_000,
  });
