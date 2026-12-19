/**
 * Grid event memory: 8,321 real Grid-India disturbance records and the M34 model that learned from
 * them. Shows the real data, how the model learns (time split, four heads, what it weighs), how well it does on events
 * it never saw, and lets you ask it about a trip, see which substations are likely to trip again, and browse history.
 */
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { Pressable, ScrollView, Text, TextInput, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { http } from '../../lib/api/client';

interface Head {
  key: 'precedent' | 'escalation' | 'recurrence' | 'p_natural';
  name: string; algorithm: string; question: string; result: Record<string, number | null> | string | null;
  learned?: { feature: string; words: string; weight: number }[]; baseline?: Record<string, number> | null; status?: string;
}
interface Summary {
  data: {
    raw_records: number; modelled_events: number; first: string; last: string; escalated: number; source: string;
    split: { train: number; val: number; test: number } | null;
    by_year: { year: number; n: number; escalated: number }[];
    by_cause: { cause: string; n: number; escalation_rate: number }[];
    by_region: { region: string; n: number }[];
    by_category: { category: string; n: number; meaning: string }[];
  };
  model: { name: string; title: string; version: string; algorithm: string; split: string; trained_at: string; notes: string;
    gates: { metric: string; op: string; target: number; value: number | null; pass: boolean | null; desc?: string }[] };
  heads: Head[];
  related: { name: string; title: string; status: string; what: string };
}
interface Ev { event_id: string; start: string; region: string; state: string; category: string; cause: string; escalated: boolean;
  mw_lost: number | null; restore_min: number | null; first_kind: string; first_kv: number | null; text: string }
interface Precedent { event_id: string; start_ts: string; region: string; state: string; category: string; cause: string; first_kind: string;
  first_kv: number | null; mw_lost: number | null; escalated: boolean; element: string; what_happened: string; similarity: number }
interface Match { precedents: Precedent[]; p_escalation: number; mw_p50: number; mw_p90: number; p_natural: number;
  why: { feature: string; value: number | null; shap: number }[] }

const CAUSE_WORDS: Record<string, string> = {
  islanding_radial: 'Islanding / radial feed', earth_fault: 'Earth fault', breaker_ct_pt_failure: 'Breaker, CT or PT failure',
  unknown: 'Cause not stated', lightning_weather: 'Lightning or weather', generation_loss: 'Generation loss', overload: 'Overload',
  phase_fault: 'Phase fault', protection_maloperation: 'Protection maloperation', hvdc: 'HVDC', fire: 'Fire', fog_pollution: 'Fog or pollution',
};
const pct = (x: number | null | undefined, d = 0) => (x == null ? '–' : `${(x * 100).toFixed(d)}%`);
const n = (x: number | null | undefined) => (x == null ? '–' : x.toLocaleString('en-IN'));
const EXAMPLES = [
  'Tripping of 400/220kV ICT-1 at Jabalpur due to B-phase CT burst',
  '220kV line tripped on earth fault during heavy rain and lightning',
  '132kV line tripped, capital area separated from the grid and collapsed',
];

function Bar({ frac, color }: { frac: number; color: string }) {
  return (
    <View style={styles.track}><View style={[styles.fill, { width: `${Math.max(1, Math.min(100, frac * 100))}%`, backgroundColor: color }]} /></View>
  );
}

function HeadCard({ h }: { h: Head }) {
  const { theme } = useUnistyles();
  const r = (typeof h.result === 'object' && h.result) ? h.result : {};
  let plain = '';
  if (h.key === 'precedent') plain = `For ${n(r.queries as number)} test events, the 5 most similar past events share the real cause ${pct(r.top5_same_cause as number)} of the time, and the same outcome ${pct(r.top5_same_outcome as number)}.`;
  if (h.key === 'escalation') plain = `On ${n(r.n_test as number)} test events it separates trips that became grid disturbances from those that did not with AUROC ${(r.auroc as number)?.toFixed(2)} (1.0 is perfect, 0.5 is a coin toss). When it says "will escalate" it is right ${pct(r.precision as number)} of the time and catches ${pct(r.recall as number)} of them.`;
  if (h.key === 'recurrence') plain = `Only ${pct(r.prevalence as number, 1)} of substation-months see a trip. The 10% of substations it ranks highest trip ${(r.top_decile_lift as number)?.toFixed(1)} times more often than average; ${pct(r.top_100_precision as number)} of its top 100 picks did trip.`;
  if (h.key === 'p_natural') {
    plain = r.auroc_vs_injected == null
      ? 'Not evaluated yet: it needs simulated cyber-caused trips to compare against the natural ones.'
      : `Tested against ${n(r.n_injected as number)} cyber-caused trips placed where and when an attacker would choose (any weather, substations of 220 kV and above with protection relays), it tells them from real natural trips with AUROC ${(r.auroc_vs_injected as number).toFixed(2)}. Cost: at its alert threshold, ${pct(r['natural_test_events_below_tau_0.05'] as number, 1)} of real natural trips would also be flagged for a cyber check.`;
  }
  return (
    <View style={styles.head}>
      <Text style={styles.headName}>{h.name}</Text>
      <Text style={styles.cell}>{h.question}</Text>
      <Text style={styles.algo}>{h.algorithm}</Text>
      <Text style={[styles.cell, h.key === 'p_natural' && r.auroc_vs_injected == null && { color: theme.colors.textDim }]}>{plain}</Text>
      {h.key === 'p_natural' && (h as Head & { method?: string }).method ? <Text style={styles.meta}>{(h as Head & { method?: string }).method}</Text> : null}
      {h.key === 'recurrence' && h.baseline ? (
        <Text style={styles.meta}>
          {`Honest comparison: simply counting each substation's trips in the last year already scores PR-AUC ${h.baseline.pr_auc?.toFixed(3)}; the model scores ${(r.pr_auc as number)?.toFixed(3)}. Most of its skill comes from history, which is why history features matter.`}
        </Text>
      ) : null}
      {h.learned ? (
        <View style={{ gap: 6, marginTop: 6 }}>
          <Text style={styles.metaStrong}>What it learned to look at most (TreeSHAP, average impact)</Text>
          {h.learned.slice(0, 7).map((f) => (
            <View key={f.feature} style={{ gap: 2 }}>
              <Text style={styles.meta}>{f.words}</Text>
              <Bar frac={f.weight / (h.learned?.[0]?.weight || 1)} color={theme.gold.base} />
            </View>
          ))}
        </View>
      ) : null}
    </View>
  );
}

function AskMemory() {
  const { theme } = useUnistyles();
  const [text, setText] = useState('');
  const [ask, setAsk] = useState<string | null>(null);
  const q = useQuery({
    queryKey: ['memory', 'ask', ask],
    queryFn: async () => (await http.post<Match>('/risk_ml/precedents/match', { trip: { details: ask, elements_tripped: ask }, k: 5 }, { timeout: 60000 })).data,
    enabled: !!ask,
  });
  return (
    <View style={styles.block} testID="ask-memory">
      <Text style={styles.h2}>Ask the memory about a trip</Text>
      <Text style={styles.dim}>Describe a trip the way a control-room report would. M34 finds the most similar real past events and estimates whether it will escalate.</Text>
      <View style={styles.row}>
        {EXAMPLES.map((e) => (
          <Pressable key={e} onPress={() => { setText(e); setAsk(e); }} style={styles.chip}><Text style={styles.chipText}>{e}</Text></Pressable>
        ))}
      </View>
      <View style={styles.row}>
        <TextInput style={[styles.input, { flex: 1, minWidth: 260 }]} value={text} onChangeText={setText} placeholder="e.g. 220kV line tripped on earth fault at …"
          placeholderTextColor="#6B675E" onSubmitEditing={() => text.trim().length > 5 && setAsk(text.trim())} testID="ask-input" />
        <Pressable disabled={text.trim().length < 6} onPress={() => setAsk(text.trim())} style={[styles.btnGold, text.trim().length < 6 && { opacity: 0.4 }]} testID="ask-btn">
          <Text style={styles.btnGoldText}>Ask M34</Text>
        </Pressable>
      </View>
      {q.isFetching ? <Text style={styles.dim}>Searching 8,000+ past events…</Text> : null}
      {q.isError ? <Text style={styles.dim}>The model is not loaded in risk scoring right now.</Text> : null}
      {q.data ? (
        <View style={{ gap: 10 }}>
          <View style={styles.answer}>
            <Text style={styles.big}>{pct(q.data.p_escalation)}</Text>
            <Text style={styles.cell}>{`chance this becomes a grid disturbance. Expected load lost if it does: about ${Math.round(q.data.mw_p50)} MW (could reach ${Math.round(q.data.mw_p90)} MW).`}</Text>
          </View>
          <Text style={styles.metaStrong}>The 5 most similar real events</Text>
          {q.data.precedents.map((p) => (
            <View key={p.event_id} style={styles.ev}>
              <Text style={styles.cell}>{p.what_happened || p.element}</Text>
              <Text style={styles.meta}>
                {`${p.start_ts?.slice(0, 10)} · ${p.state ?? p.region} · ${CAUSE_WORDS[p.cause] ?? p.cause} · `}
                <Text style={{ color: p.escalated ? theme.rag.crit : theme.rag.ok }}>{p.escalated ? 'became a grid disturbance' : 'stayed an incident'}</Text>
                {`${p.mw_lost ? ` · ${Math.round(p.mw_lost)} MW lost` : ''} · similarity ${p.similarity.toFixed(2)}`}
              </Text>
            </View>
          ))}
        </View>
      ) : null}
    </View>
  );
}

function Recurrence({ onPick }: { onPick: (id: string, name: string) => void }) {
  const q = useQuery({ queryKey: ['memory', 'recurrence'], queryFn: async () => (await http.get<{ items: { substation_id: string; name: string; state: string; sldc_code: string; voltage_kv: number; p: number; sub_n30: number; sub_n365: number }[] }>('/risk_ml/memory/recurrence', { params: { top_n: 12 } })).data });
  const { theme } = useUnistyles();
  const max = Math.max(...(q.data?.items ?? []).map((r) => r.p), 0.0001);
  return (
    <View style={styles.block} testID="recurrence">
      <Text style={styles.h2}>Likely to trip again in the next 30 days</Text>
      <Text style={styles.dim}>M34 recurrence ranking for the latest window. Tap a substation for its real trip history.</Text>
      {q.isError ? <Text style={styles.dim}>The model is not loaded in risk scoring right now.</Text> : null}
      {(q.data?.items ?? []).map((r) => (
        <Pressable key={r.substation_id} onPress={() => onPick(r.substation_id, r.name)} style={styles.recRow}>
          <View style={{ flex: 1, gap: 3 }}>
            <Text style={styles.cell}>{`${r.name ?? r.substation_id} (${r.voltage_kv ? `${r.voltage_kv} kV, ` : ''}${r.state ?? r.sldc_code})`}</Text>
            <Bar frac={r.p / max} color={theme.rag.warn} />
            <Text style={styles.meta}>{`${pct(r.p, 1)} chance; ${n(r.sub_n365)} trips in the last year, ${n(r.sub_n30)} in the last 30 days`}</Text>
          </View>
        </Pressable>
      ))}
    </View>
  );
}

function History({ substation, onClear }: { substation: { id: string; name: string } | null; onClear: () => void }) {
  const { theme } = useUnistyles();
  const [cause, setCause] = useState<string | null>(null);
  const q = useQuery({
    queryKey: ['memory', 'events', substation?.id, cause],
    queryFn: async () => (await http.get<{ total: number; items: Ev[] }>('/risk_ml/memory/events', { params: { substation: substation?.id, cause: cause ?? undefined, limit: 25 } })).data,
  });
  return (
    <View style={styles.block} testID="history">
      <Text style={styles.h2}>{substation ? `Real history: ${substation.name ?? substation.id}` : 'Browse the real history'}</Text>
      <View style={styles.row}>
        {substation ? <Pressable onPress={onClear} style={styles.chipOn}><Text style={styles.chipText}>{`${substation.name ?? substation.id} ×`}</Text></Pressable> : null}
        {['earth_fault', 'lightning_weather', 'breaker_ct_pt_failure', 'protection_maloperation', 'overload', 'fire'].map((c) => (
          <Pressable key={c} onPress={() => setCause(cause === c ? null : c)} style={cause === c ? styles.chipOn : styles.chip}>
            <Text style={styles.chipText}>{CAUSE_WORDS[c]}</Text>
          </Pressable>
        ))}
      </View>
      <Text style={styles.meta}>{q.data ? `${n(q.data.total)} matching events, newest first` : 'Loading…'}</Text>
      {(q.data?.items ?? []).map((e) => (
        <View key={e.event_id} style={styles.ev}>
          <Text style={styles.cell} numberOfLines={3}>{e.text?.replace(/^\s*\|\|\s*/, '')}</Text>
          <Text style={styles.meta}>
            {`${e.start.slice(0, 16)} · ${e.state ?? e.region} · ${e.category ?? 'uncategorised'} · ${CAUSE_WORDS[e.cause] ?? e.cause}${e.mw_lost ? ` · ${Math.round(e.mw_lost)} MW lost` : ''}${e.restore_min ? ` · restored in ${Math.round(e.restore_min)} min` : ''} · `}
            <Text style={{ color: e.escalated ? theme.rag.crit : theme.rag.ok }}>{e.escalated ? 'grid disturbance' : 'incident'}</Text>
          </Text>
        </View>
      ))}
    </View>
  );
}

export function MemoryScreen() {
  const { theme } = useUnistyles();
  const q = useQuery({ queryKey: ['memory', 'summary'], queryFn: async () => (await http.get<Summary>('/risk_ml/memory/summary', { timeout: 60000 })).data, staleTime: 600_000 });
  const [sub, setSub] = useState<{ id: string; name: string } | null>(null);
  const s = q.data;
  const maxYear = Math.max(...(s?.data.by_year ?? []).map((y) => y.n), 1);
  const maxCause = Math.max(...(s?.data.by_cause ?? []).map((c) => c.n), 1);
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="memory">
      <View style={{ gap: 6 }}>
        <Text style={styles.h1} role="heading" aria-level={1}>Grid event memory</Text>
        <Text style={styles.lead}>
          Every grid disturbance India's grid operator has reported since 2017, read and remembered by one model, M34. It answers four questions
          about a new trip: has this happened before, will it escalate, where will it happen again, and does it look natural or like an attack.
        </Text>
      </View>
      {q.isError ? <Text style={styles.dim}>The memory could not be loaded (risk scoring service).</Text> : null}
      {s ? (
        <>
          <View style={styles.facts}>
            <View style={styles.fact}><Text style={styles.big}>{n(s.data.raw_records)}</Text><Text style={styles.meta}>real disturbance records</Text></View>
            <View style={styles.fact}><Text style={styles.big}>{n(s.data.modelled_events)}</Text><Text style={styles.meta}>{`events the model learns from (${n(s.data.raw_records - s.data.modelled_events)} records could not be parsed)`}</Text></View>
            <View style={styles.fact}><Text style={styles.big}>{`${s.data.first.slice(0, 4)} to ${s.data.last.slice(0, 4)}`}</Text><Text style={styles.meta}>{`${s.data.first} to ${s.data.last}`}</Text></View>
            <View style={styles.fact}><Text style={styles.big}>{pct(s.data.escalated / s.data.modelled_events)}</Text><Text style={styles.meta}>became grid disturbances</Text></View>
          </View>
          <Text style={styles.meta}>{`Source: ${s.data.source}.`}</Text>

          <View style={styles.split}>
            <View style={styles.half}>
              <Text style={styles.h2}>Events per year</Text>
              {s.data.by_year.map((y) => (
                <View key={y.year} style={styles.barRow}>
                  <Text style={styles.barLabel}>{y.year}</Text>
                  <View style={{ flex: 1 }}><Bar frac={y.n / maxYear} color={theme.gold.deep} /></View>
                  <Text style={styles.barNum}>{n(y.n)}</Text>
                </View>
              ))}
            </View>
            <View style={styles.half}>
              <Text style={styles.h2}>What causes them</Text>
              {s.data.by_cause.map((c) => (
                <View key={c.cause} style={styles.barRow}>
                  <Text style={[styles.barLabel, { width: 170 }]}>{CAUSE_WORDS[c.cause] ?? c.cause}</Text>
                  <View style={{ flex: 1 }}><Bar frac={c.n / maxCause} color={theme.gold.deep} /></View>
                  <Text style={styles.barNum}>{n(c.n)}</Text>
                  <Text style={[styles.meta, { width: 110 }]}>{`${pct(c.escalation_rate)} escalate`}</Text>
                </View>
              ))}
            </View>
          </View>

          <View style={styles.block}>
            <Text style={styles.h2}>How it learns</Text>
            {[
              `Reads each report: the text, the elements that tripped, the region and the outcome.`,
              `Adds what was true at that moment: the element's and the area's past trips, weather, grid frequency and load.`,
              `Splits by time so it is tested on the future: learns from ${n(s.data.split?.train)} events before July 2024, tunes on ${n(s.data.split?.val)} up to June 2025, and is graded on ${n(s.data.split?.test)} events from July 2025 to September 2026 that it never saw.`,
              `Trains four parts, one per question (below), and must pass a minimum score on those unseen events before it is trusted.`,
              `Keeps learning: each new disturbance joins the memory, and retraining adds it to what the model knows.`,
            ].map((t, i) => (
              <View key={i} style={styles.stepRow}><Text style={styles.stepNo}>{i + 1}</Text><Text style={[styles.cell, { flex: 1 }]}>{t}</Text></View>
            ))}
            <Text style={styles.meta}>{`Model ${s.model.name} version ${s.model.version}, trained ${s.model.trained_at?.slice(0, 10)}. ${s.model.algorithm}.`}</Text>
          </View>

          <View style={styles.block}>
            <Text style={styles.h2}>The four questions it answers, and how well</Text>
            <View style={styles.heads}>{s.heads.map((h) => <HeadCard key={h.key} h={h} />)}</View>
            <View style={{ gap: 3 }}>
              <Text style={styles.metaStrong}>Pass marks on the unseen test events</Text>
              {s.model.gates.map((g) => (
                <Text key={g.metric} style={[styles.meta, { color: g.pass === true ? theme.rag.ok : g.pass === false ? theme.rag.crit : theme.colors.textDim }]}>
                  {`${g.pass === true ? 'Passed' : g.pass === false ? 'Failed' : 'Pending'}: ${g.desc ?? g.metric} (${g.value == null ? 'not measured yet' : g.value.toFixed(3)}, needs ${g.op} ${g.target.toFixed(3)})`}
                </Text>
              ))}
            </View>
          </View>
        </>
      ) : q.isPending ? <Text style={styles.dim}>Loading the memory…</Text> : null}

      <AskMemory />
      <View style={styles.split}>
        <View style={styles.half}><Recurrence onPick={(id, name) => setSub({ id, name })} /></View>
        <View style={styles.half}><History substation={sub} onClear={() => setSub(null)} /></View>
      </View>
      <View style={styles.block}>
        <Text style={styles.h2}>Where you see it in Karñ</Text>
        <Text style={styles.cell}>When a live trip happens, Respond shows "Recurrence watch: element likely to trip again (M34)" and "Trip matches a past escalation (M34 precedent)" alerts. On Command, a trip that coincides with a security event on the same device is raised as cyber-physical.</Text>
        {s ? <Text style={styles.meta}>{`Related model ${s.related.name}, ${s.related.title} (${s.related.status}): ${s.related.what}`}</Text> : null}
      </View>
    </ScrollView>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 16, xl: 28 }, paddingVertical: 24, gap: 28 },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 28, xl: 40 } },
  h2: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 18 },
  lead: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 16, lineHeight: 25, maxWidth: 900 },
  dim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  metaStrong: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14, lineHeight: 21 },
  algo: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  big: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 26, xl: 32 }, fontVariant: ['tabular-nums'] },
  facts: { flexDirection: 'row', flexWrap: 'wrap', borderTopWidth: 1, borderBottomWidth: 1, borderColor: theme.colors.rule },
  fact: { flexGrow: 1, flexBasis: 0, minWidth: 180, paddingVertical: 14, paddingHorizontal: 16, gap: 2, borderRightWidth: 1, borderRightColor: theme.colors.rule },
  split: { flexDirection: { xs: 'column', xl: 'row' }, gap: 32, alignItems: 'flex-start' },
  half: { flex: 1, minWidth: 0, gap: 8, width: '100%' },
  barRow: { flexDirection: 'row', alignItems: 'center', gap: 10, minHeight: 22 },
  barLabel: { width: 48, color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  barNum: { width: 56, textAlign: 'right', color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12, fontVariant: ['tabular-nums'] },
  track: { height: 8, backgroundColor: theme.colors.well },
  fill: { height: 8 },
  block: { gap: 10 },
  stepRow: { flexDirection: 'row', gap: 14, paddingVertical: 6, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  stepNo: { width: 22, color: theme.gold.text, fontFamily: theme.font.sansSemi, fontSize: 15 },
  heads: { flexDirection: { xs: 'column', xl: 'row' }, flexWrap: 'wrap', gap: 20 },
  head: { flexBasis: { xl: '47%' }, flexGrow: 1, gap: 6, paddingTop: 10, borderTopWidth: 3, borderTopColor: theme.gold.deep },
  headName: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 16 },
  row: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, alignItems: 'center' },
  chip: { paddingHorizontal: 10, paddingVertical: 6, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 15 },
  chipOn: { paddingHorizontal: 10, paddingVertical: 6, borderWidth: 1, borderColor: theme.gold.base, backgroundColor: theme.gold.faint, borderRadius: 15 },
  chipText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  input: { minHeight: 40, paddingHorizontal: 12, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: theme.radius.tile, color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14, backgroundColor: theme.colors.well },
  btnGold: { minHeight: 40, paddingHorizontal: 16, justifyContent: 'center', borderRadius: theme.radius.tile, backgroundColor: theme.gold.base },
  btnGoldText: { color: '#000000', fontFamily: theme.font.sansSemi, fontSize: 14 },
  answer: { flexDirection: 'row', alignItems: 'center', gap: 16, padding: 14, backgroundColor: theme.colors.well, borderRadius: theme.radius.tile, flexWrap: 'wrap' },
  ev: { gap: 3, paddingVertical: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  recRow: { paddingVertical: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
}));
