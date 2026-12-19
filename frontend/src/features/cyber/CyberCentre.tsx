/**
 * S30 Cyber Alert Centre. Live attack ribbon, attack stories along the kill chain,
 * open cyber alerts with the full "why", analyst actions (step-up where required), KPIs and ATT&CK coverage.
 * Data: sentinel (/api/sentinel/*), live updates on the realtime `cyber` channel.
 */
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useState } from 'react';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { Panel } from '../../components/ui/Panel';
import { PriorityMark } from '../../components/ui/Priority';
import { withStepUp } from '../../components/ui/StepUp';
import { sentinelApi, type CyberAlert, type Story } from '../../lib/api/ops';
import { useRealtime } from '../../lib/ws/realtime';
import { IsolatePanel } from '../register/RegisterScreen';
import { useSession } from '../../stores/session';
import { domainParam, targetInfo, useTarget } from '../../stores/target';

const KILLCHAIN = ['recon', 'initial_access', 'execution', 'command_and_control', 'collection', 'exfiltration', 'impact'];
const STAGE_LABEL: Record<string, string> = {
  recon: 'reconnaissance', initial_access: 'initial access', execution: 'execution', command_and_control: 'command and control',
  collection: 'collection', exfiltration: 'exfiltration', impact: 'impact',
};
const furthest = (stages: string[]) => [...KILLCHAIN].reverse().find((k) => stages.includes(k)) ?? '';
const fmtAgo = (ts: number) => {
  const s = Math.max(0, Date.now() / 1000 - ts);
  return s < 60 ? `${Math.round(s)} s ago` : s < 3600 ? `${Math.round(s / 60)} min ago` : `${(s / 3600).toFixed(1)} h ago`;
};
const fmtDur = (s: number | null) => (s == null ? '–' : s < 60 ? `${Math.round(s)} s` : `${(s / 60).toFixed(1)} min`);

function Countdown({ until }: { until: number | null }) {
  const [now, setNow] = useState(Date.now() / 1000);
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(id);
  }, []);
  if (!until) return null;
  const left = until - now;
  return (
    <Text style={[styles.meta, left < 0 && styles.late]} accessibilityLabel="time left to acknowledge">
      {left < 0 ? `ack overdue ${fmtDur(-left)}` : `ack in ${fmtDur(left)}`}
    </Text>
  );
}

function Kpi({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <View style={styles.kpi}>
      <Text style={styles.kpiValue}>{value}</Text>
      <Text style={styles.kpiLabel}>{label}</Text>
      {hint ? <Text style={styles.meta}>{hint}</Text> : null}
    </View>
  );
}

function StoryLane({ s, onPick }: { s: Story; onPick: (id: string) => void }) {
  return (
    <Pressable style={styles.lane} onPress={() => onPick(s.story_id)} accessibilityRole="button" testID={`story-${s.story_id}`}>
      <View style={styles.laneHead}>
        <PriorityMark p={s.priority} />
        <Text style={styles.laneTitle} numberOfLines={1}>{s.title}</Text>
        {s.reportable ? <Text style={styles.tag}>{s.sabotage ? 'CERT-In 6 h + 24 h' : 'CERT-In 6 h'}</Text> : null}
      </View>
      <Text style={styles.meta}>
        {`Reached ${STAGE_LABEL[furthest(s.stages)] ?? 'unknown stage'} (${s.stages.length} of ${KILLCHAIN.length} stages). ${s.alert_count} alert${s.alert_count === 1 ? '' : 's'} on ${s.devices.length} device${s.devices.length === 1 ? '' : 's'} in ${s.sldc_code ?? s.region ?? 'national'}, last ${fmtAgo(s.last_seen)}. ATT&CK ${s.techniques.slice(0, 3).join(', ') || '–'}`}
      </Text>
    </Pressable>
  );
}

function Why({ a }: { a: CyberAlert }) {
  const ex = a.explain as { expert_votes?: Record<string, string>; shap_top?: Array<[string, number]>; novelty?: number; rule?: string; model?: string };
  const parts = Object.entries(a.score_parts ?? {}).sort((x, y) => y[1] - x[1]);
  return (
    <View style={styles.why}>
      <Text style={styles.h3}>Why it fired</Text>
      <Text style={styles.body}>
        {a.source.startsWith('rule:') ? `Rule ${a.source.slice(5)}` : a.source.startsWith('correlation:') ? `Correlation ${a.source.slice(12)}${ex.model ? ` (${ex.model})` : ''}`
          : a.source === 'ml' ? 'Unified cyber model (M36) and experts' : a.source === 'novelty' ? 'Novel behaviour (no known class fits)' : a.source}
        {` · ${a.canonical_class.replace(/_/g, ' ')} · confidence ${(a.confidence * 100).toFixed(0)}%`}
      </Text>
      {ex.expert_votes ? <Text style={styles.meta}>{`Expert votes: ${Object.entries(ex.expert_votes).map(([k, v]) => `${k}=${v}`).join(', ')}`}</Text> : null}
      {ex.shap_top?.length ? <Text style={styles.meta}>{`Top factors: ${ex.shap_top.slice(0, 5).map(([f, v]) => `${f} (${v.toFixed(2)})`).join(', ')}`}</Text> : null}
      {ex.novelty != null ? <Text style={styles.meta}>{`Novelty ${(ex.novelty * 100).toFixed(0)}%`}</Text> : null}
      <Text style={styles.h3}>{`Why ${a.priority}`}</Text>
      {parts.map(([k, v]) => (
        <View key={k} style={styles.barRow}>
          <Text style={styles.barLabel}>{k.replace(/_/g, ' ')}</Text>
          <View style={styles.barTrack}><View style={[styles.barFill, { width: `${Math.round(v * 100)}%` }]} /></View>
        </View>
      ))}
      <Text style={styles.meta}>{`Evidence: ${JSON.stringify(a.evidence)}`}</Text>
      <Text style={styles.meta}>{`ATT&CK: ${a.techniques.join(', ') || '–'} · kill-chain stage: ${a.enrichment?.killchain_stage ?? '–'} · CERT-In category suggestion: ${a.enrichment?.certin_category ?? '–'}`}</Text>
    </View>
  );
}

function Drawer({ id, onClose }: { id: string; onClose: () => void }) {
  const qc = useQueryClient();
  const perms = useSession((s) => s.user?.permissions ?? []);
  const q = useQuery({ queryKey: ['sentinel', 'alert', id], queryFn: () => sentinelApi.alert(id) });
  const [msg, setMsg] = useState<string | null>(null);
  const run = async (label: string, fn: () => Promise<unknown>) => {
    setMsg(null);
    try {
      await withStepUp(fn);
      setMsg(`${label}: done`);
      await qc.invalidateQueries({ queryKey: ['sentinel'] });
    } catch (e) {
      setMsg(`${label}: ${(e as { response?: { data?: { detail?: string } } }).response?.data?.detail ?? 'failed'}`);
    }
  };
  const a = q.data;
  return (
    <Panel title={a ? a.title : 'Alert'} loading={q.isPending} error={q.isError} provenance={a?.evidence && 'source_dataset' in a.evidence ? 'replayed' : 'simulated'}
           aside={<Pressable onPress={onClose} accessibilityRole="button"><Text style={styles.link}>Close</Text></Pressable>} testID="alert-drawer">
      {a ? (
        <View style={styles.drawer}>
          <View style={styles.laneHead}>
            <PriorityMark p={a.priority} />
            <Text style={styles.body}>{`${a.device_id ?? 'no device'} · ${a.sldc_code ?? a.region ?? 'national'} · ${a.state} · seen ${a.count}×`}</Text>
          </View>
          <Why a={a} />
          <View style={styles.actions}>
            {perms.includes('cyberalert:act') && a.state === 'new' ? <Btn label="Acknowledge" onPress={() => run('Acknowledge', () => sentinelApi.act(id, 'ack'))} /> : null}
            {perms.includes('cyberalert:act') && ['new', 'ack', 'assigned'].includes(a.state) ? <Btn label="Escalate to incident" onPress={() => run('Escalate', () => sentinelApi.act(id, 'escalate'))} /> : null}
            {perms.includes('ioc:block') && (a.evidence as { dst?: string }).dst ? <Btn label="Block indicator" danger onPress={() => run('Block', () => sentinelApi.blockIoc(id))} /> : null}
            {perms.includes('cyberalert:act') ? <Btn label="True positive" onPress={() => run('Verdict', () => sentinelApi.verdict(id, 'true_positive'))} /> : null}
            {perms.includes('cyberalert:act') ? <Btn label="False positive" onPress={() => run('Verdict', () => sentinelApi.verdict(id, 'false_positive'))} /> : null}
            {perms.includes('cyberalert:act') && a.state !== 'resolved' ? <Btn label="Resolve" onPress={() => run('Resolve', () => sentinelApi.act(id, 'resolve'))} /> : null}
          </View>
          {msg ? <Text style={styles.meta} role="status">{msg}</Text> : null}
          {a.device_id ? <IsolatePanel id={a.device_id} /> : null}
          <Text style={styles.h3}>Who was told</Text>
          {(a.notifications ?? []).slice(0, 12).map((n) => (
            <Text key={n.notification_id} style={styles.meta}>
              {`tier ${n.tier} · ${n.channel} · ${n.recipient} · ${n.status}${n.acked_at ? ' · acknowledged' : ''}`}
            </Text>
          ))}
          <Text style={styles.meta}>Email and SMS are drafted and queued; the demo never sends them.</Text>
        </View>
      ) : null}
    </Panel>
  );
}

function Btn({ label, onPress, danger }: { label: string; onPress: () => void; danger?: boolean }) {
  return (
    <Pressable onPress={onPress} style={[styles.btn, danger && styles.btnDanger]} accessibilityRole="button">
      <Text style={styles.btnText}>{label}</Text>
    </Pressable>
  );
}

export function CyberCentre() {
  const qc = useQueryClient();
  const [pick, setPick] = useState<string | null>(null);
  const [storyPick, setStoryPick] = useState<string | null>(null);
  const target = useTarget((s) => s.target);
  const dom = domainParam(target);
  const alerts = useQuery({ queryKey: ['sentinel', 'alerts', 'open', target], queryFn: () => sentinelApi.alerts({ state: 'open', limit: 200, domain: dom }), refetchInterval: 15_000 });
  const stories = useQuery({ queryKey: ['sentinel', 'stories', target], queryFn: () => sentinelApi.stories(dom), refetchInterval: 15_000 });
  const metrics = useQuery({ queryKey: ['sentinel', 'metrics'], queryFn: sentinelApi.metrics, refetchInterval: 30_000 });
  const health = useQuery({ queryKey: ['sentinel', 'health'], queryFn: sentinelApi.health, refetchInterval: 60_000 });
  const coverage = useQuery({ queryKey: ['sentinel', 'coverage'], queryFn: sentinelApi.coverage, staleTime: 300_000 });
  const live = useRealtime(['cyber']);

  useEffect(() => {
    if (live.messages.length) void qc.invalidateQueries({ queryKey: ['sentinel'] });
  }, [live.messages.length, qc]);

  const storyAlerts = useMemo(() => (storyPick ? (alerts.data ?? []).filter((a) => a.story_id === storyPick) : alerts.data ?? []), [alerts.data, storyPick]);
  const m = metrics.data;
  const h = health.data;

  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="cyber-centre">
      <View style={styles.header}>
        <Text style={styles.h1} role="heading" aria-level={1}>{target === 'all' ? 'Cyber alert centre' : 'Cyber alert centre: ' + targetInfo(target).label}</Text>
        <Text style={styles.meta}>
          {h ? `${h.rules} rules · ${h.iocs.toLocaleString('en-IN')} indicators · ML: ${h.ml.startsWith('loaded') ? 'loaded' : 'not loaded (rules active)'} · ${h.areas_reporting} areas streaming · live link ${live.status}` : '…'}
        </Text>
      </View>

      <View style={styles.kpis}>
        <Kpi label="Open P1" value={String(m?.open_p1 ?? '–')} />
        <Kpi label="Open P2" value={String(m?.open_p2 ?? '–')} />
        <Kpi label="Mean time to detect" value={fmtDur(m?.mttd_s ?? null)} hint={m?.truth_episodes ? `${m.detected}/${m.truth_episodes} scenario steps detected` : 'needs scenario runs'} />
        <Kpi label="Mean time to acknowledge" value={fmtDur(m?.mtta_s ?? null)} />
        <Kpi label="False-positive rate" value={m?.fp_rate == null ? '–' : `${(m.fp_rate * 100).toFixed(1)}%`} hint="from analyst verdicts" />
        <Kpi label="ATT&CK ICS coverage" value={coverage.data?.coverage_pct == null ? '–' : `${coverage.data.coverage_pct}%`} hint="techniques with a rule" />
      </View>

      <View style={styles.row}>
        <View style={styles.main}>
          <Panel title="Attack stories" provenance="simulated" loading={stories.isPending} error={stories.isError} skeletonHeight={240}
                 aside={storyPick ? <Pressable onPress={() => setStoryPick(null)}><Text style={styles.link}>Show all alerts</Text></Pressable> : undefined}>
            <View style={styles.list}>
              {(stories.data ?? []).length === 0 ? <Text style={styles.body}>No open attack stories.</Text> :
                (stories.data ?? []).map((s) => <StoryLane key={s.story_id} s={s} onPick={setStoryPick} />)}
            </View>
          </Panel>
        </View>
        <View style={styles.side}>
          {pick ? <Drawer id={pick} onClose={() => setPick(null)} /> : (
            <Panel title={storyPick ? 'Alerts in this story' : 'Open cyber alerts'} provenance="simulated" loading={alerts.isPending} error={alerts.isError} skeletonHeight={240}>
              <View style={styles.list}>
                {storyAlerts.length === 0 ? <Text style={styles.body}>Nothing open.</Text> : storyAlerts.slice(0, 60).map((a) => (
                  <Pressable key={a.alert_id} style={styles.alertRow} onPress={() => setPick(a.alert_id)} accessibilityRole="button" testID={`cx-${a.alert_id}`}>
                    <PriorityMark p={a.priority} />
                    <View style={{ flex: 1, minWidth: 0 }}>
                      <Text style={styles.rowTitle} numberOfLines={1}>{a.title}</Text>
                      <Text style={styles.meta} numberOfLines={1}>{`${a.canonical_class.replace(/_/g, ' ')} · ${a.device_id ?? '–'} · ${a.sldc_code ?? a.region ?? 'IN'} · ${fmtAgo(a.ts)}`}</Text>
                    </View>
                  </Pressable>
                ))}
              </View>
            </Panel>
          )}
        </View>
      </View>

      <Panel title="ATT&CK techniques: covered by rules and seen live" provenance="historical" loading={coverage.isPending} error={coverage.isError} skeletonHeight={80}>
        <View style={styles.heat}>
          {[...new Set([...(coverage.data?.covered_by_rules ?? []), ...(coverage.data?.seen ?? [])])].sort().map((t) => {
            const seen = coverage.data?.seen.includes(t);
            const cov = coverage.data?.covered_by_rules.includes(t);
            return (
              <View key={t} style={[styles.cell, seen ? styles.cellSeen : cov ? styles.cellCov : styles.cellGap]} accessibilityLabel={`${t} ${seen ? 'seen' : cov ? 'covered' : 'gap'}`}>
                <Text style={styles.cellText}>{t}</Text>
              </View>
            );
          })}
        </View>
        <Text style={styles.meta}>{`Covered ${coverage.data?.covered_by_rules.length ?? 0} of ${coverage.data?.techniques ?? '–'} ATT&CK ICS techniques by rules; ML detections add more once the model is loaded (${coverage.data?.ml ?? '–'}).`}</Text>
      </Panel>
    </ScrollView>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 16, xl: 28 }, paddingVertical: 24, gap: 24 },
  header: { gap: 2 },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 20, xl: 24, xxl: 30 } },
  h3: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 13, marginTop: 6 },
  body: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14, paddingHorizontal: 2 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  late: { color: '#E5484D' },
  link: { color: theme.focus, fontFamily: theme.font.sansMedium, fontSize: 13 },
  ribbon: { gap: 8, paddingHorizontal: 14, paddingBottom: 12 },
  chip: { flexDirection: 'row', gap: 8, width: 280, padding: 10, borderRadius: theme.radius.tile, backgroundColor: theme.colors.well,
          borderWidth: 1, borderColor: theme.colors.rule },
  chipTitle: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  kpis: { flexDirection: 'row', flexWrap: 'wrap', borderTopWidth: 1, borderBottomWidth: 1, borderColor: theme.colors.rule },
  kpi: { flexGrow: 1, flexBasis: 0, minWidth: 150, paddingVertical: 14, paddingHorizontal: 16, gap: 2, borderRightWidth: 1, borderRightColor: theme.colors.rule },
  kpiValue: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 22, xl: 26 }, fontVariant: ['tabular-nums'] },
  kpiLabel: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 12 },
  row: { flexDirection: { xs: 'column', xl: 'row' }, gap: { xs: 12, xl: 16 } },
  main: { flex: { xl: 7 }, minWidth: 0 },
  side: { flex: { xl: 5 }, minWidth: 0 },
  list: { paddingHorizontal: 14, paddingBottom: 12 },
  lane: { paddingVertical: 10, gap: 4, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  laneHead: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  laneTitle: { flex: 1, color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 14 },
  tag: { color: theme.gold.text, borderWidth: 1, borderColor: theme.gold.deep, fontFamily: theme.font.sansMedium, fontSize: 11,
         paddingHorizontal: 6, paddingVertical: 2, borderRadius: 2 },
  chain: { flexDirection: 'row', justifyContent: 'space-between' },
  stage: { alignItems: 'center', gap: 2, flex: 1 },
  stageDot: { width: 12, height: 12, borderRadius: 6 },
  stageEmpty: { borderWidth: 1, borderColor: theme.colors.rule },
  stageLabel: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 10 },
  alertRow: { flexDirection: 'row', alignItems: 'center', gap: 8, minHeight: 44, paddingVertical: 4, borderBottomWidth: 1,
              borderBottomColor: theme.colors.rule },
  rowTitle: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  drawer: { paddingHorizontal: 14, paddingBottom: 14, gap: 6 },
  why: { gap: 4 },
  barRow: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  barLabel: { width: 150, color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  barTrack: { flex: 1, height: 6, backgroundColor: theme.colors.well, borderRadius: 3 },
  barFill: { height: 6, backgroundColor: theme.gold.deep, borderRadius: 3 },
  actions: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, marginTop: 8 },
  btn: { minHeight: 40, paddingHorizontal: 12, justifyContent: 'center', borderRadius: theme.radius.tile, borderWidth: 1,
         borderColor: theme.colors.rule, backgroundColor: theme.colors.well },
  btnDanger: { borderColor: '#E5484D' },
  btnText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  heat: { flexDirection: 'row', flexWrap: 'wrap', gap: 4, paddingHorizontal: 14, paddingBottom: 8 },
  cell: { paddingHorizontal: 6, paddingVertical: 3, borderRadius: 2, borderWidth: 1 },
  cellSeen: { backgroundColor: '#E5484D', borderColor: '#E5484D' },
  cellCov: { backgroundColor: theme.colors.well, borderColor: theme.gold.deep },
  cellGap: { borderStyle: 'dashed', borderColor: theme.colors.rule },
  cellText: { color: theme.colors.text, fontFamily: theme.font.mono, fontSize: 11 },
}));
