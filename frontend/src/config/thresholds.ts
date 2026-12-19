/**
 * RAG thresholds live here, not in components (config/thresholds.toml). The IEGC band itself comes from the
 * API (`band` on /frequency/pulse); this fallback is used only until the first response.
 *  - inside the IEGC band 49.90–50.05 Hz: within band
 *  - outside the band but inside 49.80–50.20 Hz: degraded (amber)
 *  - outside 49.80–50.20 Hz: out of band (red)
 */
export const IEGC_BAND: [number, number] = [49.9, 50.05];
export const FREQ_CRIT: [number, number] = [49.8, 50.2];

/** Pulse ticks every 10 s; a live panel older than 3 ticks is stale. */
export const PULSE_TICK_MS = 10_000;
export const STALE_AFTER_TICKS = 3;

/** Minimum voltage for substations on the national wall map. */
export const WALL_MIN_KV = 220;
export const WALL_SUBSTATION_LIMIT = 5000;

/** Days requested for the frequency memory band (the lake holds 1,532). */
export const MEMORY_DAYS = 2000;
/** Phone shows the last year of the memory band; wider screens show all of it. */
export const MEMORY_DAYS_PHONE = 371;

export type FreqStatus = 'green' | 'amber' | 'red';

export function freqStatus(hz: number, band: [number, number] = IEGC_BAND): FreqStatus {
  if (hz >= band[0] && hz <= band[1]) return 'green';
  if (hz >= FREQ_CRIT[0] && hz <= FREQ_CRIT[1]) return 'amber';
  return 'red';
}
