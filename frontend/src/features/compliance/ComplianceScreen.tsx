/**
 * Compliance (S12): the CERT-In / CEA control scores, rolled up NLDC → RLDC → SLDC like the grid itself, by the five
 * areas and by NIST CSF function. Every control opens its live evidence (the query, numerator/denominator, history).
 * Time sync against NIC / NPL is shown because CERT-In requires it for log correlation.
 */
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { http } from '../../lib/api/client';
import { ragColor } from '../../theme/tokens';

type Rag = 'red' | 'amber' | 'green' | 'grey';
interface AreaScore { score: number | null; rag: Rag; counts: Record<string, number>; evaluated_weight_pct: number }
interface TreeNode { id: string; scope: string; name?: string; overall: number | null; rag: Rag; evaluated_weight_pct: number; areas: Record<string, AreaScore>; children?: TreeNode[] }
interface Control { control_id: string; area: string; title: string; source_document: string; clause: string; check_type: string; evidence_query: string; weight: number }
interface Evaluation { control_id: string; status: string; score: number | null; ts: number }
interface Evidence {
  control: Control; evaluation: { status: string; score: number | null; evidence: Record<string, unknown>; ts: number } | null;
  history: Array<{ ts: number; status: string; score: number | null }>;
}
interface Ntp { latest: { server: string; offset_ms: number; rag: Rag; ts: number; method: string } | null; servers: string[]; warn_ms: number; crit_ms: number }

const api = {
  tree: async () => (await http.get<TreeNode & { evaluated_at: number; run_id: string }>('/compliance/scores/tree')).data,
  csf: async () => (await http.get<{ functions: Array<{ function: string; score: number | null; controls: string[] }> }>('/compliance/scores/csf')).data,
  controls: async () => (await http.get<Control[]>('/compliance/controls')).data,
  evaluations: async () => (await http.get<{ rows: Evaluation[] }>('/compliance/evaluations')).data.rows,
  evidence: async (id: string) => (await http.get<Evidence>(`/compliance/evidence/${id}`)).data,
  ntp: async () => (await http.get<Ntp>('/compliance/ntp')).data,
};
const AREA: Record<string, string> = {
  iot_security: 'IoT security', continuous_monitoring: 'Continuous monitoring', vulnerability_management: 'Vulnerability management',
  supply_chain: 'Supply chain', incident_response: 'Incident response',
};
const CSF: Record<string, string> = { GV: 'Govern', ID: 'Identify', PR: 'Protect', DE: 'Detect', RS: 'Respond', RC: 'Recover' };
const STATUS_TONE: Record<string, Rag> = { pass: 'green', partial: 'amber', fail: 'red', not_evaluated: 'grey' };
const sc = (x: number | null | undefined) => (x == null ? '–' : x.toFixed(1));
const IST = new Intl.DateTimeFormat('en-IN', { timeZone: 'Asia/Kolkata', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false });

function TreeRow({ node, depth, open, toggle }: { node: TreeNode; depth: number; open: Set<string>; toggle: (id: string) => void }) {
  const isOpen = open.has(node.id);
  const kids = node.children ?? [];
  return (
    <>
      <Pressable onPress={() => kids.length && toggle(node.id)} style={styles.trow} accessibilityRole={kids.length ? 'button' : undefined} aria-expanded={kids.length ? isOpen : undefined}>
        <View style={{ width: 16 * depth }} />
        <Text style={styles.caret}>{kids.length ? (isOpen ? '▾' : '▸') : ' '}</Text>
        <View style={[styles.dot, { backgroundColor: ragColor(node.rag) }]} />
        <Text style={[styles.cell, { flex: 1 }]} numberOfLines={1}>{node.name ?? node.id}</Text>
        <Text style={styles.score}>{sc(node.overall)}</Text>
        {Object.keys(AREA).map((a) => (
          <Text key={a} style={[styles.areaCell, { color: ragColor(node.areas[a]?.rag ?? 'grey') }]}>{sc(node.areas[a]?.score)}</Text>
        ))}
      </Pressable>
      {isOpen ? kids.map((k) => <TreeRow key={k.id} node={k} depth={depth + 1} open={open} toggle={toggle} />) : null}
    </>
  );
}

function EvidencePanel({ id }: { id: string }) {
  const q = useQuery({ queryKey: ['evidence', id], queryFn: () => api.evidence(id), staleTime: 60_000 });
  const d = q.data;
  if (!d) return <Text style={styles.dim}>{q.isError ? 'Evidence unavailable' : 'Loading evidence…'}</Text>;
  return (
    <View style={styles.evidence} testID="evidence">
      <Text style={styles.meta}>{`${d.control.source_document}, ${d.control.clause} · ${d.control.check_type} · weight ${d.control.weight}`}</Text>
      <Text style={styles.meta}>{`Check: ${d.control.evidence_query}`}</Text>
      {d.evaluation ? (
        <View style={styles.kv}>
          {Object.entries(d.evaluation.evidence).map(([k, v]) => (
            <Text key={k} style={styles.meta}><Text style={styles.cell}>{`${k.replace(/_/g, ' ')}: `}</Text>{typeof v === 'number' ? v.toLocaleString('en-IN') : JSON.stringify(v)}</Text>
          ))}
        </View>
      ) : null}
      <View style={styles.hist}>
        {d.history.slice(0, 30).reverse().map((h, i) => (
          <View key={i} style={[styles.histBar, { backgroundColor: ragColor(STATUS_TONE[h.status] ?? 'grey'), height: 6 + 18 * (h.score ?? 0) }]} />
        ))}
        <Text style={styles.meta}>{`  last ${Math.min(30, d.history.length)} evaluations`}</Text>
      </View>
    </View>
  );
}

export function ComplianceScreen() {
  const { theme } = useUnistyles();
  const tree = useQuery({ queryKey: ['compliance', 'tree'], queryFn: api.tree, refetchInterval: 60_000 });
  const csf = useQuery({ queryKey: ['compliance', 'csf'], queryFn: api.csf, refetchInterval: 60_000 });
  const controls = useQuery({ queryKey: ['compliance', 'controls'], queryFn: api.controls, staleTime: 30 * 60_000 });
  const evals = useQuery({ queryKey: ['compliance', 'evals'], queryFn: api.evaluations, refetchInterval: 60_000 });
  const ntp = useQuery({ queryKey: ['compliance', 'ntp'], queryFn: api.ntp, refetchInterval: 60_000 });
  const [open, setOpen] = useState<Set<string>>(new Set(['NLDC']));
  const [area, setArea] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>('fail');
  const [sel, setSel] = useState<string | null>(null);
  const t = tree.data;
  const evalBy = new Map((evals.data ?? []).map((e) => [e.control_id, e]));
  const rows = (controls.data ?? []).filter((c) => (!area || c.area === area) && (!status || evalBy.get(c.control_id)?.status === status));
  const n = ntp.data?.latest;
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="compliance">
      <View style={{ gap: 2 }}>
        <Text style={styles.h1} role="heading" aria-level={1}>Compliance</Text>
        <Text style={styles.dim}>{`CERT-In Directions 2022, CERT-In smart-city guidelines and CEA Cyber Security Regulations 2021, checked automatically against the fleet${t ? `. Last run ${IST.format(new Date(t.evaluated_at * 1000))} IST` : ''}.`}</Text>
      </View>
      <View style={styles.kpis}>
        <View style={styles.kpi}>
          <Text style={[styles.kpiValue, { color: ragColor(t?.rag ?? 'grey') }]}>{sc(t?.overall)}</Text>
          <Text style={styles.kpiLabel}>{`overall score, ${t ? t.evaluated_weight_pct.toFixed(0) : '–'}% of weight evaluated`}</Text>
        </View>
        {Object.entries(AREA).map(([k, label]) => {
          const a = t?.areas[k];
          const active = area === k;
          return (
            <Pressable key={k} onPress={() => setArea(active ? null : k)} style={[styles.kpi, styles.areaTile, active && styles.areaOn]} accessibilityRole="button" aria-pressed={active}>
              <Text style={[styles.kpiValue, { color: ragColor(a?.rag ?? 'grey') }]}>{sc(a?.score)}</Text>
              <Text style={styles.kpiLabel}>{label}</Text>
              <Text style={styles.meta}>{a ? `${a.counts.pass ?? 0} pass · ${a.counts.partial ?? 0} partial · ${a.counts.fail ?? 0} fail · ${a.counts.not_evaluated ?? 0} n/e` : ''}</Text>
            </Pressable>
          );
        })}
        <View style={styles.kpi}>
          <Text style={[styles.kpiValue, { color: ragColor(n?.rag ?? 'grey') }]}>{n ? `${(n.offset_ms / 1000).toFixed(2)} s` : '–'}</Text>
          <Text style={styles.kpiLabel}>{n ? `clock offset vs ${n.server} (warn ${ntp.data!.warn_ms} ms, critical ${ntp.data!.crit_ms} ms)` : 'time sync'}</Text>
        </View>
      </View>
      <View style={styles.split}>
        <View style={styles.wide}>
          <View style={styles.blockHead}>
            <Text style={styles.h2}>By control area, down the hierarchy</Text>
            <Text style={styles.dim}>Tap a row to open its regions and states</Text>
          </View>
          <View style={styles.thead}>
            <Text style={[styles.th, { flex: 1, paddingLeft: 30 }]}>Control centre</Text>
            <Text style={[styles.th, { width: 56, textAlign: 'right' }]}>Overall</Text>
            {Object.values(AREA).map((a) => <Text key={a} style={[styles.th, styles.areaCell]} numberOfLines={2}>{a}</Text>)}
          </View>
          {t ? <TreeRow node={{ ...t, name: 'All India (NLDC)' }} depth={0} open={open} toggle={(id) => setOpen((s) => { const x = new Set(s); if (x.has(id)) x.delete(id); else x.add(id); return x; })} /> : null}
        </View>
        <View style={styles.narrow}>
          <View style={styles.blockHead}>
            <Text style={styles.h2}>NIST CSF functions</Text>
            <Text style={styles.dim}>The same controls, mapped to CSF 2.0</Text>
          </View>
          {(csf.data?.functions ?? []).map((f) => (
            <View key={f.function} style={styles.csfRow}>
              <Text style={[styles.cell, { width: 90 }]}>{CSF[f.function] ?? f.function}</Text>
              <View style={styles.track}><View style={[styles.fill, { width: `${f.score ?? 0}%`, backgroundColor: (f.score ?? 0) >= 80 ? theme.rag.ok : (f.score ?? 0) >= 60 ? theme.rag.warn : theme.rag.crit }]} /></View>
              <Text style={styles.score}>{sc(f.score)}</Text>
            </View>
          ))}
        </View>
      </View>
      <View>
        <View style={styles.blockHead}>
          <Text style={styles.h2}>Controls</Text>
          <View style={styles.filters}>
            {[null, 'fail', 'partial', 'pass', 'not_evaluated'].map((k) => (
              <Pressable key={String(k)} onPress={() => setStatus(k)} style={[styles.chip, status === k && styles.chipOn]} accessibilityRole="button" aria-pressed={status === k}>
                <Text style={styles.chipText}>{k ? k.replace('_', ' ') : 'all'}</Text>
              </Pressable>
            ))}
            <Text style={styles.dim}>{`${rows.length} controls${area ? ' in ' + AREA[area] : ''}`}</Text>
          </View>
        </View>
        {rows.map((c) => {
          const e = evalBy.get(c.control_id);
          return (
            <View key={c.control_id}>
              <Pressable onPress={() => setSel(sel === c.control_id ? null : c.control_id)} style={styles.row} accessibilityRole="button" aria-expanded={sel === c.control_id} testID="control-row">
                <Text style={styles.mono}>{c.control_id}</Text>
                <View style={[styles.dot, { backgroundColor: ragColor(STATUS_TONE[e?.status ?? 'not_evaluated']) }]} />
                <View style={{ flex: 1, gap: 1 }}>
                  <Text style={styles.cell}>{c.title}</Text>
                  <Text style={styles.meta}>{`${AREA[c.area] ?? c.area} · ${c.source_document} ${c.clause}`}</Text>
                </View>
                <Text style={styles.meta}>{e ? `${e.status.replace('_', ' ')}${e.score != null ? ` · ${(e.score * 100).toFixed(0)}%` : ''}` : '–'}</Text>
              </Pressable>
              {sel === c.control_id ? <EvidencePanel id={c.control_id} /> : null}
            </View>
          );
        })}
      </View>
    </ScrollView>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 16, xl: 28 }, paddingVertical: { xs: 16, xl: 24 }, gap: { xs: 18, xl: 24 } },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 26, xl: 36 }, letterSpacing: -0.4 },
  h2: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 17 },
  dim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  mono: { color: theme.gold.text, fontFamily: theme.font.mono, fontSize: 12, width: 64 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14 },
  kpis: { flexDirection: 'row', flexWrap: 'wrap', gap: { xs: 14, xl: 20 }, paddingVertical: 12, borderTopWidth: 1, borderBottomWidth: 1, borderColor: theme.colors.rule },
  kpi: { gap: 2, minWidth: 110, maxWidth: 230 },
  areaTile: { paddingHorizontal: 8, paddingVertical: 4, borderWidth: 1, borderColor: 'transparent' },
  areaOn: { borderColor: theme.gold.base, backgroundColor: theme.colors.well },
  kpiValue: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 20, xl: 26 }, fontVariant: ['tabular-nums'] },
  kpiLabel: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  split: { flexDirection: { xs: 'column', xl: 'row' }, gap: 28 },
  wide: { flex: 3, minWidth: 0 },
  narrow: { flex: 2, minWidth: 0, gap: 4 },
  blockHead: { gap: 6, paddingBottom: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  thead: { flexDirection: 'row', alignItems: 'flex-end', gap: 6, paddingVertical: 6 },
  th: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 11 },
  trow: { flexDirection: 'row', alignItems: 'center', gap: 6, paddingVertical: 7, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  caret: { color: theme.colors.textDim, width: 12, fontSize: 12 },
  dot: { width: 9, height: 9, borderRadius: 5 },
  score: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 13, width: 56, textAlign: 'right', fontVariant: ['tabular-nums'] },
  areaCell: { width: { xs: 44, xl: 84 }, textAlign: 'right', fontFamily: theme.font.sansMedium, fontSize: 12, fontVariant: ['tabular-nums'] },
  csfRow: { flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 7 },
  track: { flex: 1, height: 8, backgroundColor: theme.colors.well },
  fill: { height: 8 },
  filters: { flexDirection: 'row', flexWrap: 'wrap', alignItems: 'center', gap: 6 },
  chip: { paddingHorizontal: 10, paddingVertical: 5, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 14 },
  chipOn: { borderColor: theme.gold.base, backgroundColor: theme.colors.well },
  chipText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12, textTransform: 'capitalize' },
  row: { flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  evidence: { gap: 4, padding: 12, marginVertical: 6, borderWidth: 1, borderColor: theme.colors.rule, backgroundColor: theme.colors.panel },
  kv: { gap: 2, paddingVertical: 4 },
  hist: { flexDirection: 'row', alignItems: 'flex-end', gap: 2, paddingTop: 6 },
  histBar: { width: 6 },
}));
