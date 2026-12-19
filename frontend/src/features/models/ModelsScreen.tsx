/**
 * Assurance, detection models: one row per model with its accuracy gates in plain words.
 * Grouped by the question it answers. A model below its gates runs in shadow (records, never pages); failing gates
 * are shown as failing: nothing is hidden. Open a row for every gate.
 */
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { riskApi, type ModelCard } from '../../lib/api/ops';

const GROUPS: Array<{ title: string; ids: string[] }> = [
  { title: 'Detect attacks', ids: ['M36', 'M1', 'M2', 'M3', 'M3b', 'M3c', 'M5', 'M6', 'M7', 'M8', 'M9', 'M19', 'M21', 'M24', 'M25', 'M26', 'M27', 'M28', 'M18'] },
  { title: 'Detect anomalies and stealthy manipulation', ids: ['M4', 'M10', 'M11', 'M20', 'M23', 'M30'] },
  { title: 'Predict failure, load and exploitation', ids: ['M12', 'M13', 'M14', 'M15', 'M16', 'M17', 'M22', 'M29', 'M33'] },
  { title: 'Remember past events', ids: ['M34', 'M35'] },
  { title: 'Respond', ids: ['M31', 'M32'] },
];

const METRIC_WORDS: Record<string, string> = {
  macro_f1: 'balanced accuracy (macro F1)', binary_attack_f1: 'attack vs normal F1', normal_recall: 'normal traffic kept quiet',
  mean_auroc: 'accuracy on unseen datasets (AUROC)', ece: 'calibration error', withheld_detection: 'unseen attack family caught',
  fp_per_day: 'false alarms per day', tpr_at_fpr_le_005: 'attacks caught at 0.5% false alarms', event_f1: 'attack-event F1', auroc: 'AUROC', mae: 'mean error', mape: 'mean % error', recall: 'recall', precision: 'precision',
};

/** "sources.edge_iiot.canonical.macro_f1" -> "Edge iiot: balanced accuracy (macro F1)" */
function words(metric: string): string {
  const parts = metric.split('.');
  const last = parts[parts.length - 1];
  const scope = parts.filter((p) => !['sources', 'canonical', 'universal', 'fusion', 'replay', 'novelty', 'test', 'datasets', 'lodo', last].includes(p)).join(' ').replace(/_/g, ' ');
  const what = METRIC_WORDS[last] ?? last.replace(/_/g, ' ');
  return scope ? `${scope[0].toUpperCase()}${scope.slice(1)}: ${what}` : what[0].toUpperCase() + what.slice(1);
}

const fmt = (v: number | null) => (v == null ? 'pending' : Math.abs(v) < 10 ? v.toFixed(3) : v.toFixed(1));

function Row({ m }: { m: ModelCard }) {
  const { theme } = useUnistyles();
  const [open, setOpen] = useState(false);
  const gates = m.gates ?? [];
  const passed = gates.filter((g) => g.pass === true).length;
  const failing = gates.filter((g) => g.pass === false);
  const worst = failing.map((g) => ({ g, gap: g.value == null ? 0 : Math.abs(Number(g.value) - g.target) / (Math.abs(g.target) || 1) }))
    .sort((a, b) => b.gap - a.gap)[0]?.g;
  const status = m.gate_pass === true ? 'Passes, alerts live' : m.gate_pass === false ? 'Below gate, shadow only' : (m.status ?? 'Not evaluated');
  const tone = m.gate_pass === true ? theme.rag.ok : m.gate_pass === false ? theme.rag.warn : theme.colors.textDim;
  return (
    <View style={styles.rowWrap} testID={`model-${m.name}`}>
      <Pressable onPress={() => setOpen(!open)} style={styles.row} accessibilityRole="button" aria-expanded={open}>
        <Text style={styles.id}>{m.name}</Text>
        <View style={{ flex: 3, minWidth: 0, gap: 2 }}>
          <Text style={styles.cell} numberOfLines={1}>{m.title ?? ''}</Text>
          <Text style={styles.meta} numberOfLines={1}>
            {worst ? `Biggest shortfall: ${words(worst.metric)} ${fmt(worst.value)} (needs ${worst.op} ${worst.target})` : gates.length ? 'All gates met' : 'No gates recorded'}
          </Text>
        </View>
        <Text style={[styles.status, { color: tone }]}>{status}</Text>
        <Text style={styles.num}>{gates.length ? `${passed}/${gates.length}` : '–'}</Text>
        <Text style={styles.chev}>{open ? '−' : '+'}</Text>
      </Pressable>
      {open ? (
        <View style={styles.gates}>
          {gates.map((g, i) => (
            <Text key={i} style={[styles.meta, { color: g.pass === false ? theme.rag.warn : g.pass === true ? theme.colors.text : theme.colors.textDim }]}>
              {`${g.pass === true ? 'Met' : g.pass === false ? 'Not met' : 'Pending'}: ${words(g.metric)} ${fmt(g.value)} (needs ${g.op} ${g.target})`}
            </Text>
          ))}
          <Text style={styles.meta}>{`Version ${m.version ?? '–'}, ${m.status ?? ''}${m.loaded_in_risk_ml.startsWith('loaded') ? ', loaded in risk scoring' : ''}`}</Text>
        </View>
      ) : null}
    </View>
  );
}

export function ModelsScreen() {
  const q = useQuery({ queryKey: ['risk', 'models'], queryFn: riskApi.models, refetchInterval: 120_000 });
  const by = Object.fromEntries((q.data?.models ?? []).map((m) => [m.name, m]));
  const all = q.data?.models ?? [];
  const pass = all.filter((m) => m.gate_pass === true).length;
  const fail = all.filter((m) => m.gate_pass === false).length;
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="models">
      <View style={{ gap: 4 }}>
        <Text style={styles.h1} role="heading" aria-level={1}>Detection models</Text>
        <Text style={styles.dim}>
          {q.data ? `${pass} of ${all.length} models pass their accuracy gates and alert live; ${fail} are below a gate and run in shadow (they record detections but never page). Risk scoring: ${q.data.risk_method ?? '–'}.`
            : q.isError ? 'Model registry unavailable.' : 'Loading the model registry…'}
        </Text>
      </View>
      {GROUPS.map((g) => {
        const ms = g.ids.map((id) => by[id]).filter(Boolean) as ModelCard[];
        const missing = g.ids.filter((id) => !by[id]);
        if (!q.data) return null;
        return (
          <View key={g.title} style={styles.group}>
            <View style={styles.groupHead}>
              <Text style={styles.h2}>{g.title}</Text>
              <Text style={styles.dim}>{`${ms.filter((m) => m.gate_pass === true).length} of ${ms.length} pass`}</Text>
            </View>
            {ms.map((m) => <Row key={m.name} m={m} />)}
            {missing.length ? <Text style={[styles.meta, { paddingTop: 8 }]}>{`Not trained yet: ${missing.join(', ')}`}</Text> : null}
          </View>
        );
      })}
    </ScrollView>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 16, xl: 28 }, paddingVertical: 24, gap: 28 },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 26, xl: 32 } },
  h2: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 17 },
  dim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  group: { gap: 0 },
  groupHead: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'baseline', paddingBottom: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  rowWrap: { borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  row: { flexDirection: 'row', alignItems: 'center', gap: 16, paddingVertical: 10 },
  id: { width: 48, color: theme.gold.text, fontFamily: theme.font.mono, fontSize: 13 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14 },
  status: { width: 190, fontFamily: theme.font.sansMedium, fontSize: 13 },
  num: { width: 52, textAlign: 'right', color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 15, fontVariant: ['tabular-nums'] },
  chev: { width: 18, color: theme.gold.base, fontFamily: theme.font.sansSemi, fontSize: 18, textAlign: 'center' },
  gates: { paddingLeft: 64, paddingBottom: 12, gap: 3 },
}));
