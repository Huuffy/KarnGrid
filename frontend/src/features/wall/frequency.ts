/** Pure data shaping for the pulse strip and the memory band (unit-tested). */
import type { FrequencyDailyRow, FrequencyPulse } from '../../lib/api/types';

export function pctInBand(points: [string, number][], band: [number, number]): number | null {
  if (!points.length) return null;
  const inside = points.filter(([, hz]) => hz >= band[0] && hz <= band[1]).length;
  return (inside / points.length) * 100;
}

export function lastPoint(p: FrequencyPulse | undefined): { at: Date; hz: number } | null {
  const last = p?.points[p.points.length - 1];
  return last ? { at: new Date(last[0]), hz: last[1] } : null;
}

const DAY = 86_400_000;

function isoDay(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

export interface MemoryCell {
  date: string;
  week: number;
  /** 0 = Monday … 6 = Sunday */
  dow: number;
  row: FrequencyDailyRow | null;
}

/**
 * Lay the daily rows on a calendar band: one cell per day, weeks as columns, Monday on top.
 * Days missing at source (or with no in-band figure) are kept as gap cells, never dropped.
 */
export function calendarCells(rows: FrequencyDailyRow[], lastNDays?: number) {
  if (!rows.length) return { cells: [] as MemoryCell[], weeks: [] as string[], gaps: [] as string[] };
  const byDate = new Map(rows.map((r) => [r.date, r]));
  const sorted = [...byDate.keys()].sort();
  const endMs = Date.parse(`${sorted[sorted.length - 1]}T00:00:00Z`);
  let startMs = Date.parse(`${sorted[0]}T00:00:00Z`);
  if (lastNDays) startMs = Math.max(startMs, endMs - (lastNDays - 1) * DAY);
  const startDow = (new Date(startMs).getUTCDay() + 6) % 7;
  const weekStartMs = startMs - startDow * DAY;

  const cells: MemoryCell[] = [];
  const gaps: string[] = [];
  const weeks: string[] = [];
  for (let ms = startMs; ms <= endMs; ms += DAY) {
    const date = isoDay(ms);
    const offset = Math.round((ms - weekStartMs) / DAY);
    const week = Math.floor(offset / 7);
    const dow = offset % 7;
    if (weeks.length <= week) weeks.push(isoDay(weekStartMs + week * 7 * DAY));
    const row = byDate.get(date) ?? null;
    if (!row || row.pct_in_band == null) gaps.push(date);
    cells.push({ date, week, dow, row });
  }
  return { cells, weeks, gaps };
}

/** Mean % in band per calendar year, over days that have a figure. */
export function yearlyInBand(rows: FrequencyDailyRow[]): { year: string; pct: number; days: number }[] {
  const acc = new Map<string, { sum: number; n: number }>();
  for (const r of rows) {
    if (r.pct_in_band == null) continue;
    const y = r.date.slice(0, 4);
    const a = acc.get(y) ?? { sum: 0, n: 0 };
    a.sum += r.pct_in_band;
    a.n += 1;
    acc.set(y, a);
  }
  return [...acc.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([year, { sum, n }]) => ({ year, pct: sum / n, days: n }));
}
