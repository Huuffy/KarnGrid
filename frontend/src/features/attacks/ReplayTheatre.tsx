/**
 * "Watch Karñ defend it": a scenario replay on the digital twin, narrated step by step. For each step: what the
 * attacker does, what Karñ should notice, and the verdict as it happens: caught (with the time and the detector),
 * seen only by a model in shadow mode, missed, or still watching. Beside it: the real target sites on the map and the
 * detections as they arrive. A Red/Blue/Judge run adds one bar per round (breached / detected / contained).
 */
import { useQuery } from '@tanstack/react-query';
import { router } from 'expo-router';
import { useMemo } from 'react';
import { Pressable, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import GridMap from '../../components/map/GridMap';
import { http } from '../../lib/api/client';
import { commandApi } from '../../lib/api/command';
import type { Alert, CyberAlert } from '../../lib/api/ops';

interface ExpSentinel { step: string; canonical_class: string; within_s: number; min_priority: string }
interface ExpAlert { step: string; rule: string; within_s: number }
interface ScenarioDef { id: string; title: string; duration_s: number; steps: string[]; expected_detections: { sentinel?: ExpSentinel[]; alerts?: ExpAlert[] } }
interface RunStep { id: string; at_s: number; started: boolean; done: boolean }
interface Run { status: string; start: string; targets: Record<string, string[]>; elapsed_s: number; steps: RunStep[] }
interface JudgeRun { run_id: string; state: string; summary: { rounds?: Array<{ round: number; mode: string; tally: Record<string, number> }> } | string }
export interface Narration { intro: string; steps: Record<string, { attacker: string; watch: string }> }

type Verdict = 'pending' | 'now' | 'watching' | 'caught' | 'shadow' | 'missed' | 'none';
const PRI = { P1: 1, P2: 2, P3: 3, P4: 4 } as Record<string, number>;
const ROLE_ORDER = ['vendor_vpn', 'vpn', 'same_vendor_vpns', 'jump_host', 'hmi', 'rtu', 'rtus', 'relays', 'plcs', 'controllers', 'flooded',
  'feeders', 'hes', 'portals', 'ddos', 'cameras', 'towers_default_creds', 'streetlights', 'iccc'];
const mmss = (s: number) => `${Math.floor(s / 60)}:${String(Math.max(0, Math.round(s % 60))).padStart(2, '0')}`;

export function ReplayTheatre({ scenario, narration, judgeRunId, running }: { scenario: string; narration?: Narration; judgeRunId?: string | null; running?: boolean }) {
  const { theme, rt } = useUnistyles();
  const defs = useQuery({ queryKey: ['sim', 'scenarios'], queryFn: async () => (await http.get<ScenarioDef[]>('/simulator/scenarios')).data, staleTime: 10 * 60_000 });
  const st = useQuery({
    queryKey: ['sim', 'status'],
    queryFn: async () => (await http.get<{ runs: Record<string, Run>; history: Array<Run & { scenario: string }> }>('/simulator/scenario/status')).data,
    refetchInterval: 2000,
  });
  const def = defs.data?.find((d) => d.id === scenario);
  const live = st.data?.runs[scenario];
  const run: Run | undefined = live ?? (running ? undefined : [...(st.data?.history ?? [])].reverse().find((h) => h.scenario === scenario));
  const startTs = run ? Date.parse(run.start) / 1000 : null;
  const elapsed = run ? (live ? run.elapsed_s : def?.duration_s ?? run.elapsed_s) : 0;
  const targets = useMemo(() => Object.entries(run?.targets ?? {}).flatMap(([role, ids]) => ids.map((id) => ({ role, id }))), [run]);
  const ids = targets.map((t) => t.id).join(',');
  const det = useQuery({
    queryKey: ['replay', 'det', scenario, startTs, ids], enabled: !!startTs && targets.length > 0, refetchInterval: live ? 3000 : false,
    queryFn: async () => {
      const cy: CyberAlert[] = [];
      const al: Alert[] = [];
      for (const t of targets.slice(0, 12)) {
        cy.push(...(await http.get<{ items: CyberAlert[] }>('/sentinel/cyber-alerts', { params: { device_id: t.id, include_shadow: true, limit: 100 } })).data.items
          .filter((a) => Math.max(a.ts, (a as CyberAlert & { last_ts?: number }).last_ts ?? a.ts) >= (startTs ?? 0) - 5));
        al.push(...(await http.get<{ items: Alert[] }>('/alerts/alerts', { params: { device_id: t.id, limit: 50 } })).data.items
          .filter((a) => Math.max(a.ts_open, a.ts_last) >= (startTs ?? 0) - 5));
      }
      // "seen" = when this alert last fired: a repeat on an open alert counts as a detection at that moment
      const cs = cy.map((a) => ({ ...a, seen: Math.max(a.ts, (a as CyberAlert & { last_ts?: number }).last_ts ?? a.ts) }));
      const as_ = al.map((a) => ({ ...a, seen: Math.max(a.ts_open, a.ts_last) }));
      return { cy: cs.sort((a, b) => a.seen - b.seen), al: as_.sort((a, b) => a.seen - b.seen) };
    },
  });
  const loc = useQuery({ queryKey: ['locate', ids], queryFn: () => commandApi.locate(targets.map((t) => t.id)), enabled: targets.length > 0, staleTime: 10 * 60_000 });
  const judge = useQuery({
    queryKey: ['judge', 'run', judgeRunId], enabled: !!judgeRunId, refetchInterval: (q) => ((q.state.data as JudgeRun | undefined)?.state === 'done' ? false : 4000),
    queryFn: async () => (await http.get<JudgeRun>(`/judge/judge/runs/${judgeRunId}`)).data,
  });

  const stepIds = run?.steps ?? def?.steps.map((id) => ({ id, at_s: 0, started: false, done: false })) ?? [];
  const steps = stepIds.map((s) => {
    const es = (def?.expected_detections.sentinel ?? []).filter((e) => e.step === s.id);
    const ea = (def?.expected_detections.alerts ?? []).filter((e) => e.step === s.id);
    const after = (startTs ?? 0) + s.at_s - 5;
    const cy = (det.data?.cy ?? []).filter((a) => a.seen >= after && es.some((e) => e.canonical_class === a.canonical_class));
    const real = cy.find((a) => !a.title.startsWith('[shadow]') && es.some((e) => (PRI[a.priority] ?? 9) <= (PRI[e.min_priority] ?? 4)));
    const shadow = cy.find((a) => a.title.startsWith('[shadow]') || a.priority === 'P4');
    const gridAl = (det.data?.al ?? []).find((a) => a.seen >= after && ea.some((e) => e.rule === a.rule));
    // a new alert gives the exact detection time; a repeat on an already-open alert only tells us it fired again
    const fresh = real ? real.ts >= after : gridAl ? gridAl.ts_open >= after : false;
    const hitTs = real || gridAl ? (fresh ? (real ? real.ts : gridAl!.ts_open) : -1) : null;
    const by = real ? `${real.priority} · ${real.source.replace(/^rule:/, 'rule ').replace(/^ml:/, 'model ')}` : gridAl ? `grid alert ${gridAl.rule}` : null;
    const window = Math.max(0, ...es.map((e) => e.within_s), ...ea.map((e) => e.within_s));
    const hasExp = es.length + ea.length > 0;
    let v: Verdict = 'pending';
    if (s.started && !s.done && live) v = 'now';
    if (s.started) {
      if (hitTs) v = 'caught';
      else if (!hasExp) v = s.done || !live ? 'none' : v;
      else if (elapsed > s.at_s + window || !live) v = shadow ? 'shadow' : 'missed';
      else v = 'watching';
    }
    return { ...s, v, late: hitTs && hitTs > 0 && startTs ? Math.max(0, Math.round(hitTs - (startTs + s.at_s))) : null, by, n: narration?.steps[s.id] };
  });
  const expectedSteps = steps.filter((s) => s.v !== 'none');
  const caught = steps.filter((s) => s.v === 'caught').length;
  const decided = steps.filter((s) => s.v === 'caught' || s.v === 'missed' || s.v === 'shadow').length;
  const firstTs = Math.min(...[...(det.data?.cy ?? []).filter((a) => !a.title.startsWith('[shadow]')).map((a) => a.seen), ...(det.data?.al ?? []).map((a) => a.seen)]);
  const mttd = Number.isFinite(firstTs) && startTs ? Math.max(0, Math.round(firstTs - startTs)) : null;

  const colour: Record<Verdict, string> = { pending: theme.colors.rule, now: theme.gold.base, watching: theme.gold.base, caught: theme.rag.ok,
    shadow: theme.rag.warn, missed: theme.rag.crit, none: theme.rag.none };
  const word = (s: (typeof steps)[number]) => ({
    pending: `starts at ${mmss(s.at_s)}`, now: 'happening now', watching: 'watching…', caught: s.late != null ? `caught in ${s.late} s` : 'caught (its open alert fired again)',
    shadow: 'seen only by a model in shadow mode', missed: 'missed', none: 'no detection expected',
  })[s.v];

  const where = new Map((loc.data ?? []).map((d) => [d.device_id, d]));
  const ordered = [...targets].sort((a, b) => (ROLE_ORDER.indexOf(a.role) + 99) % 99 - (ROLE_ORDER.indexOf(b.role) + 99) % 99);
  const coords: number[] = [];
  for (let i = 1; i < ordered.length; i++) {
    const a = where.get(ordered[i - 1].id), b = where.get(ordered[i].id);
    if (a && b && ordered[i - 1].role !== ordered[i].role) coords.push(a.lon, a.lat, b.lon, b.lat);
  }
  const hitDev = new Set([...(det.data?.cy ?? []).map((a) => a.device_id), ...(det.data?.al ?? []).map((a) => a.device_id)]);
  const pts = ordered.map((t) => ({ t, d: where.get(t.id) })).filter((x) => x.d);
  const pad = 0.4;
  const bounds = pts.length ? ([Math.min(...pts.map((x) => x.d!.lon)) - pad, Math.min(...pts.map((x) => x.d!.lat)) - pad,
    Math.max(...pts.map((x) => x.d!.lon)) + pad, Math.max(...pts.map((x) => x.d!.lat)) + pad] as [number, number, number, number]) : null;
  const summary = judge.data ? (typeof judge.data.summary === 'string' ? JSON.parse(judge.data.summary || '{}') : judge.data.summary) : null;
  const finished = run && !live;

  return (
    <View style={styles.wrap} testID="replay-theatre">
      {run ? (
        <View style={[styles.banner, { borderColor: finished ? (caught === expectedSteps.length ? theme.rag.ok : theme.rag.warn) : theme.gold.base }]}>
          <Text style={styles.bannerBig}>{live ? `Running: ${mmss(run.elapsed_s)} of ${mmss(def?.duration_s ?? 0)}` : 'Demo finished'}</Text>
          <Text style={styles.bannerText}>
            {`Karñ caught ${caught} of ${expectedSteps.length} attack steps${decided < expectedSteps.length && live ? ' so far' : ''}`
              + `${mttd != null ? `; first detection after ${mttd} s` : ''}. ${(det.data?.cy.length ?? 0) + (det.data?.al.length ?? 0)} alerts on ${targets.length} real devices.`}
          </Text>
        </View>
      ) : null}
      <View style={styles.split}>
        <View style={styles.stepsCol}>
          {steps.map((s, i) => (
            <View key={s.id} style={[styles.step, (s.v === 'now' || s.v === 'watching') && styles.stepNow]} testID={`replay-step-${s.v}`}>
              <View style={[styles.num, { backgroundColor: colour[s.v] }]}>
                <Text style={styles.numText}>{s.v === 'caught' ? '✓' : s.v === 'missed' ? '✕' : s.v === 'shadow' ? '◐' : String(i + 1)}</Text>
              </View>
              <View style={{ flex: 1, gap: 2 }}>
                <Text style={styles.time}>{mmss(s.at_s)}</Text>
                <Text style={styles.attacker}>{`Attacker: ${s.n?.attacker ?? s.id.replace(/_/g, ' ')}`}</Text>
                <Text style={styles.watch}>{`Karñ should notice: ${s.n?.watch ?? '–'}`}</Text>
                <Text style={[styles.verdict, { color: s.v === 'pending' ? theme.colors.textDim : colour[s.v] }]}>
                  {word(s)}{s.by && s.v === 'caught' ? `  ·  by ${s.by}` : ''}
                </Text>
              </View>
            </View>
          ))}
        </View>
        <View style={styles.sideCol}>
          <View style={styles.mapBox}>
            <GridMap key={rt.themeName} themeName={rt.themeName === 'light' ? 'light' : 'dark'} scope={{ level: 'national', code: 'IN' }}
              showSubstations={false} fitBounds={bounds}
              lines={coords.length ? [{ key: 'path', color: caught ? theme.rag.crit : theme.gold.base, coords, width: 3, alpha: 230 }] : []}
              points={[{ key: 'targets', color: theme.gold.base, radius: 7, ring: true,
                data: pts.map((x) => ({ device_id: x.t.id, label: `${x.t.role.replace(/_/g, ' ')}: ${x.d!.name ?? x.t.id}`, lon: x.d!.lon, lat: x.d!.lat })) },
              { key: 'hit', color: theme.rag.crit, radius: 5,
                data: pts.filter((x) => hitDev.has(x.t.id)).map((x) => ({ device_id: x.t.id, label: `alert on ${x.d!.name ?? x.t.id}`, lon: x.d!.lon, lat: x.d!.lat })) }]}
              onSelectPoint={(_k, it) => router.push({ pathname: '/grid', params: { n: 'DEV:' + it.device_id, tab: 'attacks' } })}
              testID="replay-map" />
          </View>
          <Text style={styles.meta}>Gold rings: the real sites the attack targets. Red: an alert fired there. Tap one to open the device.</Text>
          <Text style={styles.h4}>Alerts as they arrive</Text>
          {!run ? <Text style={styles.dim}>Start the demo to see detections here.</Text> : null}
          {run && !(det.data?.cy.length || det.data?.al.length) ? <Text style={styles.dim}>{live ? 'Waiting for the first detection…' : 'No alerts were raised.'}</Text> : null}
          {[...(det.data?.cy ?? []).map((a) => ({ k: a.alert_id, t: a.seen, p: a.title.startsWith('[shadow]') ? 'shadow' : a.priority, title: a.title.replace('[shadow] ', '') })),
            ...(det.data?.al ?? []).map((a) => ({ k: a.alert_id, t: a.seen, p: a.severity, title: a.title }))]
            .sort((a, b) => b.t - a.t).slice(0, 7).map((a) => (
              <View key={a.k} style={styles.det}>
                <Text style={[styles.prio, { color: a.p === 'P1' || a.p === 'critical' ? theme.rag.crit : a.p === 'shadow' ? theme.rag.none : theme.rag.warn }]}>{a.p}</Text>
                <Text style={styles.cell} numberOfLines={1}>{`+${startTs ? Math.max(0, Math.round(a.t - startTs)) : '–'} s  ${a.title}`}</Text>
              </View>
            ))}
        </View>
      </View>
      {judgeRunId ? (
        <View style={styles.judge} testID="replay-judge-result">
          <Text style={styles.h4}>{`Red / Blue / Judge: ${judge.data?.state === 'done' ? 'finished' : 'running'} (${judgeRunId})`}</Text>
          <Text style={styles.dim}>Round 0 is the attack as is. Blue then isolates what got through and proposes fixes; round 1 replays the same attack against those fixes.</Text>
          {(summary?.rounds ?? []).map((r: { round: number; mode: string; tally: Record<string, number> }) => {
            const total = Object.values(r.tally).reduce((x, y) => x + y, 0) || 1;
            const seg = [['breached', 'got through', theme.rag.crit], ['shadow_only', 'model only', theme.rag.warn], ['detected', 'detected', theme.gold.base], ['contained', 'contained', theme.rag.ok]] as const;
            return (
              <View key={r.round} style={{ gap: 4 }}>
                <Text style={styles.cell}>{`Round ${r.round}: ${r.mode}`}</Text>
                <View style={styles.stack}>{seg.map(([k, , c]) => (r.tally[k] ? <View key={k} style={{ flex: r.tally[k] / total, backgroundColor: c }} /> : null))}</View>
                <Text style={styles.meta}>{seg.map(([k, l]) => `${l} ${r.tally[k] ?? 0}`).join(' · ')}</Text>
              </View>
            );
          })}
          {judge.data && !(summary?.rounds ?? []).length ? <Text style={styles.dim}>Round 0 is running on the twin (about 3 minutes per round)…</Text> : null}
        </View>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  wrap: { gap: 14 },
  h4: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 14, paddingTop: 6 },
  dim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11, lineHeight: 15 },
  cell: { flex: 1, color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13 },
  banner: { padding: 12, borderWidth: 1, gap: 3, backgroundColor: theme.colors.panel },
  bannerBig: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 18, fontVariant: ['tabular-nums'] },
  bannerText: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14 },
  split: { flexDirection: { xs: 'column', xl: 'row' }, gap: 18 },
  stepsCol: { flex: 3, gap: 8 },
  sideCol: { flex: 2, gap: 6, minWidth: 0 },
  step: { flexDirection: 'row', gap: 12, padding: 10, borderWidth: 1, borderColor: theme.colors.rule, backgroundColor: theme.colors.panel },
  stepNow: { borderColor: theme.gold.base },
  num: { width: 30, height: 30, borderRadius: 15, alignItems: 'center', justifyContent: 'center' },
  numText: { color: '#000000', fontFamily: theme.font.sansSemi, fontSize: 14 },
  time: { color: theme.colors.textDim, fontFamily: theme.font.mono, fontSize: 11 },
  attacker: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 14 },
  watch: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13 },
  verdict: { fontFamily: theme.font.sansSemi, fontSize: 13, paddingTop: 2 },
  mapBox: { height: 260, borderWidth: 1, borderColor: theme.colors.rule, overflow: 'hidden' },
  det: { flexDirection: 'row', gap: 8, paddingVertical: 4, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  prio: { width: 52, fontFamily: theme.font.sansSemi, fontSize: 11 },
  judge: { gap: 8, padding: 12, borderWidth: 1, borderColor: theme.colors.rule },
  stack: { height: 16, flexDirection: 'row', overflow: 'hidden', backgroundColor: theme.colors.well },
}));
