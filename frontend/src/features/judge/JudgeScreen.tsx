/**
 * Red / Blue / Judge: adversarial validation on the digital twin. Red replays real
 * labelled attacks, the Judge scores ground truth against detections (breached / shadow only / detected / contained,
 * false alarms), Blue isolates breached devices in the twin and proposes production changes. Production changes go
 * through their own guarded flows; this screen records the decision. The verdict ledger is hash-chained.
 */
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { Panel } from '../../components/ui/Panel';
import { withStepUp } from '../../components/ui/StepUp';
import { http } from '../../lib/api/client';
import { isolationApi } from '../../lib/api/register';
import { useSession } from '../../stores/session';

interface Round { round: number; mode: string; seed: number | null; tally: Record<string, number>; false_alarms: number; hash: string }
interface Run { run_id: string; scenario: string; state: string; started_by: string; ts_start: number; ts_end: number | null; rounds: number;
  summary: { rounds?: Round[]; stopped?: string; error?: string } }
interface Proposal { proposal_id: string; run_id: string; round: number; kind: string; device_id: string | null; surface: string | null;
  canonical_class: string | null; detail: { level?: string; why?: string }; state: string; decided_by: string | null }
interface Cell { step: string; device_id: string; verdict: string; canonical_class: string | null; executed: number; blocked: number }
interface RunDetail extends Run { verdicts: Array<{ seq: number; round: number; hash: string; payload: { cells: Cell[]; false_alarm_sources: string[]; twin_isolated: string[] } }>;
  proposals: Proposal[]; regressions: Array<{ case_id: string; step: string; device_id: string; canonical_class: string | null }> }

const api = {
  runs: async () => (await http.get<Run[]>('/judge/judge/runs')).data,
  run: async (id: string) => (await http.get<RunDetail>(`/judge/judge/runs/${id}`)).data,
  start: async (scenario: string) => (await http.post<{ run_id: string }>('/judge/judge/runs', { scenario })).data,
  decide: async (id: string, decision: string) => (await http.post<Proposal>(`/judge/judge/proposals/${id}/decide`, { decision })).data,
  verify: async () => (await http.get<{ ok: boolean; checked: number; head?: string; broken_at?: number }>('/judge/judge/verify')).data,
};
const SCENARIOS: Array<[string, string]> = [['T1', 'ITS CAN attack'], ['T2', 'Water PLC tamper'], ['T3', 'AMI meter tamper'], ['T4', 'Municipal portal attack'], ['Z1', 'Zero-day ransomware']];
const VERDICT_COLOR: Record<string, string> = { breached: '#E5484D', shadow_only: '#F2A900', detected: '#2FB36B', contained: '#7FA2FF' };
const errText = (e: unknown) => JSON.stringify((e as { response?: { data?: { detail?: unknown } } }).response?.data?.detail ?? 'failed');

function Tally({ t }: { t: Record<string, number> }) {
  return (
    <View style={styles.row}>
      {['breached', 'shadow_only', 'detected', 'contained'].map((k) => (
        <View key={k} style={[styles.tally, { borderLeftColor: VERDICT_COLOR[k] }]}>
          <Text style={styles.big}>{t[k] ?? 0}</Text>
          <Text style={styles.meta}>{k.replace('_', ' ')}</Text>
        </View>
      ))}
    </View>
  );
}

function Detail({ id }: { id: string }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['judge', 'run', id], queryFn: () => api.run(id), refetchInterval: 10_000 });
  const [msg, setMsg] = useState<string | null>(null);
  if (q.isPending) return <Panel title={id} loading skeletonHeight={300} />;
  if (q.isError || !q.data) return <Panel title={id} error />;
  const r = q.data;
  const decide = async (p: Proposal, decision: string) => {
    try {
      if (decision === 'applied' && p.kind === 'isolate' && p.device_id) {
        const iso = await withStepUp(() => isolationApi.request({ device_id: p.device_id!, level: p.detail.level ?? 'L2', reason: `Red/Blue/Judge ${p.run_id}: ${p.detail.why ?? ''}` }));
        setMsg(`${iso.id}: ${iso.state.replace('_', ' ')}`);
      }
      await api.decide(p.proposal_id, decision);
      qc.invalidateQueries({ queryKey: ['judge'] });
    } catch (e) {
      setMsg(`Not done: ${errText(e)}`);
    }
  };
  return (
    <Panel title={`${r.run_id} · ${r.scenario} · ${r.state}`} provenanceDetail="digital twin only; verdicts hash-chained" testID="judge-detail">
      <View style={styles.body}>
        {r.summary.stopped ? <Text style={styles.meta}>{`Stopped: ${r.summary.stopped}`}</Text> : null}
        {r.summary.error ? <Text style={styles.bad}>{r.summary.error}</Text> : null}
        {r.verdicts.map((v) => {
          const s = (r.summary.rounds ?? []).find((x) => x.round === v.round);
          return (
            <View key={v.seq} style={styles.round}>
              <Text style={styles.h3}>{`Round ${v.round}: ${s?.mode ?? ''}`}</Text>
              {s ? <Tally t={s.tally} /> : null}
              <Text style={styles.meta}>{`False alarms outside the attack: ${s?.false_alarms ?? 0}${v.payload.false_alarm_sources?.length ? ' (' + v.payload.false_alarm_sources.slice(0, 4).join(', ') + ')' : ''}`}</Text>
              {v.payload.twin_isolated?.length ? <Text style={styles.meta}>{`Blue isolated in the twin: ${v.payload.twin_isolated.join(', ')}`}</Text> : null}
              {v.payload.cells.slice(0, 12).map((c) => (
                <Text key={c.step + c.device_id} style={styles.mono}>
                  <Text style={{ color: VERDICT_COLOR[c.verdict] }}>{c.verdict.padEnd(12)}</Text>
                  {`${c.step} · ${c.device_id} · ${c.canonical_class ?? '–'}`}
                </Text>
              ))}
              <Text style={styles.hash}>{`hash ${v.hash.slice(0, 16)}…`}</Text>
            </View>
          );
        })}
        <Text style={styles.h3}>{`Blue proposals (${r.proposals.length})`}</Text>
        {r.proposals.map((p) => (
          <View key={p.proposal_id} style={styles.prop}>
            <Text style={styles.cell}>{`${p.kind.replace('_', ' ')} · ${p.device_id ?? ''} · ${p.surface ?? ''} · ${p.canonical_class ?? ''} · ${p.state}`}</Text>
            <Text style={styles.meta}>{p.detail.why ?? ''}</Text>
            {p.state === 'proposed' ? (
              <View style={styles.row}>
                <Pressable style={styles.btn} onPress={() => decide(p, 'applied')}>
                  <Text style={styles.btnText}>{p.kind === 'isolate' ? `Apply: isolate ${p.detail.level ?? 'L2'} (step-up)` : 'Accept'}</Text>
                </Pressable>
                <Pressable style={styles.btn} onPress={() => decide(p, 'rejected')}><Text style={styles.btnText}>Reject</Text></Pressable>
              </View>
            ) : null}
          </View>
        ))}
        {r.regressions.length ? <Text style={styles.meta}>{`Regression cases kept: ${r.regressions.length}`}</Text> : null}
        {msg ? <Text style={styles.meta}>{msg}</Text> : null}
      </View>
    </Panel>
  );
}

export function JudgeScreen() {
  const qc = useQueryClient();
  const canRun = useSession((s) => s.user?.permissions.includes('scenario:run'));
  const runs = useQuery({ queryKey: ['judge', 'runs'], queryFn: api.runs, refetchInterval: 10_000 });
  const chain = useQuery({ queryKey: ['judge', 'verify'], queryFn: api.verify, refetchInterval: 30_000 });
  const [sel, setSel] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const start = useMutation({
    mutationFn: (sc: string) => api.start(sc),
    onSuccess: (r) => { setSel(r.run_id); setMsg(null); qc.invalidateQueries({ queryKey: ['judge'] }); },
    onError: (e) => setMsg(`Not started: ${errText(e)}`),
  });
  const current = sel ?? runs.data?.[0]?.run_id ?? null;
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="judge">
      <Text style={styles.h1} role="heading" aria-level={1}>Red / Blue / Judge</Text>
      <Text style={styles.meta}>
        Red replays real labelled attacks on the digital twin (original, then the same attack after Blue's patch, then a mutation on new
        targets). The Judge scores ground truth against detections. Blue isolates breached devices in the twin and proposes production
        changes, which an operator applies through the normal guarded flows. Nothing here touches live equipment.
      </Text>
      <View style={styles.row}>
        {SCENARIOS.map(([k, label]) => (
          <Pressable key={k} disabled={!canRun || start.isPending} onPress={() => start.mutate(k)} style={[styles.btn, !canRun && { opacity: 0.4 }]} testID={`judge-start-${k}`}>
            <Text style={styles.btnText}>{`Run ${k}: ${label}`}</Text>
          </Pressable>
        ))}
        <Text style={[styles.meta, chain.data && !chain.data.ok && styles.bad]}>
          {chain.data ? (chain.data.ok ? `Verdict ledger intact (${chain.data.checked} entries)` : `Ledger broken at ${chain.data.broken_at}`) : ''}
        </Text>
      </View>
      {msg ? <Text style={styles.bad}>{msg}</Text> : null}
      <View style={styles.split}>
        <View style={{ flex: 1, minWidth: 0 }}>
          <Panel title="Runs">
            <View style={styles.body}>
              {(runs.data ?? []).length === 0 ? <Text style={styles.meta}>No runs yet.</Text> : null}
              {(runs.data ?? []).map((r) => (
                <Pressable key={r.run_id} onPress={() => setSel(r.run_id)} style={[styles.runRow, current === r.run_id && styles.sel]}>
                  <Text style={styles.cell}>{`${r.run_id} · ${r.scenario} · ${r.state} · ${r.rounds} round(s)`}</Text>
                  <Text style={styles.meta}>{`${new Date(r.ts_start * 1000).toLocaleString()} by ${r.started_by}${r.summary.stopped ? ' · ' + r.summary.stopped : ''}`}</Text>
                </Pressable>
              ))}
            </View>
          </Panel>
        </View>
        <View style={{ flex: 2, minWidth: 0 }}>{current ? <Detail id={current} /> : null}</View>
      </View>
    </ScrollView>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 16, xl: 28 }, paddingVertical: 24, gap: 18 },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 26, xl: 32 } },
  h3: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 14, marginTop: 6 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  bad: { color: theme.rag.crit, fontFamily: theme.font.sansMedium, fontSize: 12 },
  row: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, alignItems: 'center' },
  split: { flexDirection: { xs: 'column', xl: 'row' }, gap: 12, alignItems: 'flex-start' },
  body: { padding: 14, gap: 8 },
  round: { gap: 4, paddingBottom: 10, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  tally: { minWidth: 110, paddingVertical: 6, paddingHorizontal: 10, borderLeftWidth: 4, backgroundColor: theme.colors.well, borderRadius: theme.radius.tile },
  big: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 22, fontVariant: ['tabular-nums'] },
  mono: { color: theme.colors.text, fontFamily: theme.font.mono, fontSize: 12 },
  hash: { color: theme.colors.textDim, fontFamily: theme.font.mono, fontSize: 11 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13 },
  prop: { gap: 4, paddingVertical: 6, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  runRow: { paddingVertical: 8, paddingHorizontal: 6, gap: 2, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  sel: { backgroundColor: theme.colors.well },
  btn: { minHeight: 34, paddingHorizontal: 12, justifyContent: 'center', borderRadius: theme.radius.tile, backgroundColor: theme.colors.well, borderWidth: 1, borderColor: theme.colors.rule },
  btnText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
}));
