/**
 * S7 Triage. Operational alerts from the alerts service (threshold, rate, stale, flatline,
 * event memory REC-1/PRE-1, ML anomaly) next to the cyber feed from sentinel. Ack / review / assign /
 * escalate / resolve / false positive, and "Dispatch nearest team" (opens a work order with an SLA timer).
 */
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { Panel } from '../../components/ui/Panel';
import { PriorityMark, severityToPriority } from '../../components/ui/Priority';
import { commandApi } from '../../lib/api/command';
import { alertsApi, type Alert } from '../../lib/api/ops';
import { useRealtime } from '../../lib/ws/realtime';
import { IsolatePanel } from '../register/RegisterScreen';
import { useSession } from '../../stores/session';
import { domainParam, targetInfo, useTarget } from '../../stores/target';

const ago = (ts: number) => {
  const s = Date.now() / 1000 - ts;
  return s < 3600 ? `${Math.max(0, Math.round(s / 60))} min` : `${(s / 3600).toFixed(1)} h`;
};

function Row({ a, onPick, active }: { a: Alert; onPick: () => void; active: boolean }) {
  const left = a.sla_due - Date.now() / 1000;
  return (
    <Pressable onPress={onPick} style={[styles.row, active && styles.active]} accessibilityRole="button" testID={`al-${a.alert_id}`}>
      <PriorityMark p={severityToPriority(a.severity)} />
      <View style={{ flex: 1, minWidth: 0 }}>
        <Text style={styles.title} numberOfLines={1}>{a.title}</Text>
        <Text style={styles.meta} numberOfLines={1}>
          {`${a.device_id ?? a.site_id ?? '–'} in ${a.sldc_code ?? a.region ?? 'IN'}, open ${ago(a.ts_open)}${a.count > 1 ? `, repeated ${a.count} times` : ''}${a.condition_active ? '' : ', condition cleared'}${a.task_id ? ', crew dispatched' : ''}`}
        </Text>
      </View>
      <Text style={[styles.meta, a.sla_breached > 0 || left < 0 ? styles.late : null]}>{a.sla_breached || left < 0 ? 'SLA breached' : `SLA ${Math.round(left / 60)} min`}</Text>
    </Pressable>
  );
}

function Detail({ id }: { id: string }) {
  const qc = useQueryClient();
  const perms = useSession((s) => s.user?.permissions ?? []);
  const q = useQuery({ queryKey: ['alerts', 'one', id], queryFn: () => alertsApi.get(id) });
  const [msg, setMsg] = useState<string | null>(null);
  const a = q.data;
  const act = async (label: string, fn: () => Promise<unknown>) => {
    try {
      await fn();
      setMsg(`${label}: done`);
      await qc.invalidateQueries({ queryKey: ['alerts'] });
    } catch (e) {
      setMsg(`${label}: ${(e as { response?: { data?: { detail?: string } } }).response?.data?.detail ?? 'failed'}`);
    }
  };
  const ev = a ? (JSON.parse(a.evidence || '{}') as Record<string, unknown>) : {};
  return (
    <Panel title={a?.title ?? 'Alert'} loading={q.isPending} error={q.isError} provenance="simulated">
      {a ? (
        <View style={styles.detail}>
          <Text style={styles.body}>{`${a.severity} · ${a.state} · rule ${a.rule} (${a.kind})`}</Text>
          <Text style={styles.meta}>{`Device ${a.device_id ?? '–'} at ${a.site_id ?? '–'} · ${a.sldc_code ?? '–'} / ${a.region ?? '–'}`}</Text>
          <Text style={styles.meta}>{`Evidence: ${Object.entries(ev).map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : v}`).join(' · ')}`}</Text>
          {a.kind === 'event_memory' ? (
            <Text style={styles.body}>This alert comes from event memory (M34): the element's past real trips under similar conditions.</Text>
          ) : null}
          {a.incident_id ? <Text style={styles.meta}>{`Incident ${a.incident_id}`}</Text> : null}
          {a.task_id ? <Text style={styles.meta}>{`Work order ${a.task_id}`}</Text> : null}
          <View style={styles.actions}>
            {perms.includes('alert:act') ? (
              <>
                {a.state === 'new' ? <B l="Acknowledge" f={() => act('Acknowledge', () => alertsApi.act(id, 'ack'))} /> : null}
                {['new', 'ack'].includes(a.state) ? <B l="Review" f={() => act('Review', () => alertsApi.act(id, 'review'))} /> : null}
                {['new', 'ack', 'in_review', 'assigned'].includes(a.state) ? <B l="Escalate to incident" f={() => act('Escalate', () => alertsApi.act(id, 'escalate'))} /> : null}
                {['new', 'ack', 'in_review', 'assigned'].includes(a.state) ? <B l="False positive" f={() => act('False positive', () => alertsApi.act(id, 'false-positive'))} /> : null}
                {a.state !== 'resolved' ? <B l="Resolve" f={() => act('Resolve', () => alertsApi.act(id, 'resolve'))} /> : null}
              </>
            ) : null}
            {perms.includes('task:act') && !a.task_id ? <B l="Dispatch nearest team" f={() => act('Dispatch', () => alertsApi.dispatch(id))} /> : null}
          </View>
          {msg ? <Text style={styles.meta} role="status">{msg}</Text> : null}
          {a.device_id ? <IsolatePanel id={a.device_id} /> : null}
        </View>
      ) : null}
    </Panel>
  );
}

function B({ l, f }: { l: string; f: () => void }) {
  return (
    <Pressable onPress={f} style={styles.btn} accessibilityRole="button">
      <Text style={styles.btnText}>{l}</Text>
    </Pressable>
  );
}

function Chip({ on, label, onPress }: { on: boolean; label: string; onPress: () => void }) {
  return (
    <Pressable onPress={onPress} style={[styles.chip, on && styles.chipOn]} accessibilityRole="button" aria-pressed={on}>
      <Text style={[styles.chipText, on && styles.chipTextOn]}>{label}</Text>
    </Pressable>
  );
}

const SEVERITIES = ['critical', 'high', 'medium'] as const;

export function Triage() {
  const qc = useQueryClient();
  const [pick, setPick] = useState<string | null>(null);
  const [sev, setSev] = useState<string | null>(null);
  const [rule, setRule] = useState<string | null>(null);
  const target = useTarget((s) => s.target);
  const groups = useQuery({ queryKey: ['respond', 'failures', target], queryFn: () => commandApi.failures(domainParam(target)), refetchInterval: 30_000 });
  const ops = useQuery({
    queryKey: ['alerts', 'open', target, sev, rule],
    queryFn: () => alertsApi.list({ state: 'open', limit: 300, domain: domainParam(target), severity: sev ?? undefined, rule: rule ?? undefined }),
    refetchInterval: 15_000,
  });
  const stats = useQuery({ queryKey: ['alerts', 'stats'], queryFn: alertsApi.stats, refetchInterval: 30_000 });
  const live = useRealtime(['alerts']);
  useEffect(() => {
    if (live.messages.length) {
      void qc.invalidateQueries({ queryKey: ['alerts'] });
    }
  }, [live.messages.length, qc]);
  const counts = (stats.data?.by_state_severity ?? []).filter((x) => !['resolved', 'false_positive'].includes(x.state));
  const by = (sev: string) => counts.filter((x) => x.severity === sev).reduce((s, x) => s + x.n, 0);

  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="triage">
      <Text style={styles.h1} role="heading" aria-level={1}>{target === 'all' ? 'Alert triage' : 'Alert triage: ' + targetInfo(target).label}</Text>
      <Text style={styles.meta}>{`Open: ${by('critical').toLocaleString('en-IN')} critical, ${by('high').toLocaleString('en-IN')} high, ${by('medium').toLocaleString('en-IN')} medium; ${(stats.data?.sla_breached_open ?? 0).toLocaleString('en-IN')} past SLA. Filter by rule and severity, then work one device at a time: acknowledge, dispatch the nearest crew, escalate or resolve.`}</Text>
      <View style={styles.filters}>
        <Chip on={!sev} label="All severities" onPress={() => setSev(null)} />
        {SEVERITIES.map((s) => <Chip key={s} on={sev === s} label={s[0].toUpperCase() + s.slice(1)} onPress={() => setSev(sev === s ? null : s)} />)}
      </View>
      <View style={styles.filters}>
        <Chip on={!rule} label="All rules" onPress={() => setRule(null)} />
        {[...new Map((groups.data ?? []).map((g) => [g.rule, g])).values()].map((g) => (
          <Chip key={g.rule} on={rule === g.rule} label={`${g.title} (${g.alerts.toLocaleString('en-IN')})`} onPress={() => setRule(rule === g.rule ? null : g.rule)} />
        ))}
      </View>
      <View style={styles.cols}>
        <View style={styles.main}>
          <Panel title={`Grid and device alerts${ops.data ? `: ${ops.data.length === 300 ? 'first 300' : ops.data.length}` : ''}`} provenance="simulated" loading={ops.isPending} error={ops.isError} skeletonHeight={300}>
            <View style={styles.list}>
              {(ops.data ?? []).length === 0 ? <Text style={styles.body}>No open alert matches these filters.</Text>
                : (ops.data ?? []).map((a) => <Row key={a.alert_id} a={a} onPick={() => setPick(a.alert_id)} active={pick === a.alert_id} />)}
            </View>
          </Panel>
        </View>
        <View style={styles.side}>{pick ? <Detail key={pick} id={pick} /> : <Panel title="Select an alert"><Text style={[styles.meta, { paddingHorizontal: 14, paddingBottom: 14 }]}>Pick an alert on the left to see its evidence, acknowledge it, send the nearest crew, escalate it or isolate the device.</Text></Panel>}</View>
      </View>
    </ScrollView>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 16, xl: 28 }, paddingVertical: 24, gap: 14 },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 20, xl: 24 } },
  cols: { flexDirection: { xs: 'column', xl: 'row' }, gap: 16 },
  main: { flex: { xl: 7 }, gap: 16, minWidth: 0 },
  side: { flex: { xl: 5 }, minWidth: 0 },
  list: { paddingHorizontal: 14, paddingBottom: 12 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 8, minHeight: 44, borderBottomWidth: 1, borderBottomColor: theme.colors.rule, paddingVertical: 4 },
  active: { backgroundColor: theme.colors.well },
  title: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  body: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  late: { color: theme.rag.crit },
  filters: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  chip: { minHeight: 30, paddingHorizontal: 12, justifyContent: 'center', borderRadius: 15, borderWidth: 1, borderColor: theme.colors.rule },
  chipOn: { borderColor: theme.gold.base, backgroundColor: theme.gold.faint },
  chipText: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 12 },
  chipTextOn: { color: theme.colors.text },
  detail: { paddingHorizontal: 14, paddingBottom: 14, gap: 6 },
  actions: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, marginTop: 8 },
  btn: { minHeight: 40, paddingHorizontal: 12, justifyContent: 'center', borderRadius: theme.radius.tile, borderWidth: 1,
         borderColor: theme.colors.rule, backgroundColor: theme.colors.well },
  btnText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
}));
