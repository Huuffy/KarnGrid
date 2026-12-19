/**
 * Lakshya / S9 / S28: ranked risks with the plain-language "why", what-if for the five fixes,
 * apply (step-up), recommendations incl. upstream chokepoints, attack paths to crown jewels, blast radius,
 * and breach-response comparison. Data: risk-ml (/api/risk_ml/*).
 */
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { Panel } from '../../components/ui/Panel';
import { RagMark } from '../../components/ui/RagMark';
import { withStepUp } from '../../components/ui/StepUp';
import { http } from '../../lib/api/client';
import { riskApi, type WhatIfResult } from '../../lib/api/ops';
import { IsolatePanel } from '../register/RegisterScreen';
import { useSession } from '../../stores/session';

const FIXES = ['patch', 'segment', 'rotate_creds', 'monitor', 'isolate'] as const;
const FIX_LABEL: Record<string, string> = { patch: 'Patch', segment: 'Segment', rotate_creds: 'Rotate credentials', monitor: 'Monitor', isolate: 'Isolate' };

function Device({ id }: { id: string }) {
  const qc = useQueryClient();
  const perms = useSession((s) => s.user?.permissions ?? []);
  const ex = useQuery({ queryKey: ['risk', 'explain', id], queryFn: () => riskApi.explain(id) });
  const rec = useQuery({ queryKey: ['risk', 'rec', id], queryFn: () => riskApi.recommendations(id) });
  const blast = useQuery({ queryKey: ['risk', 'blast', id], queryFn: () => riskApi.blast(id) });
  const resp = useQuery({ queryKey: ['risk', 'resp', id], queryFn: async () => (await http.get(`/risk_ml/risk/response`, { params: { device_id: id, budget: 3 } })).data as {
    expected_loss: Record<string, number>; recommended: string; M32: { status?: string } } });
  const [wi, setWi] = useState<WhatIfResult | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const e = ex.data;
  return (
    <View style={{ gap: 16 }}>
      <Panel title={`Why ${id} is at risk`} provenance="simulated" loading={ex.isPending} error={ex.isError} provenanceDetail="synthetic fleet on real assets">
        {e ? (
          <View style={styles.pad}>
            <View style={styles.inline}>
              <RagMark rag={e.rag as 'green'} />
              <Text style={styles.big}>{e.score.toFixed(1)}</Text>
              <Text style={styles.meta}>{`Chance an attacker reaches it: ${(e.likelihood * 100).toFixed(1)}% (${(e.likelihood_own * 100).toFixed(1)}% from its own weaknesses, ${(e.likelihood_inherited * 100).toFixed(1)}% through connected devices). Damage if it is lost: ${(e.impact * 100).toFixed(0)} of 100. It sits on ${Math.round(e.chokepoint * 100)}% of attack paths.`}</Text>
            </View>
            {e.factors.map((f) => (
              <View key={f.factor} style={styles.bar}>
                <Text style={styles.barLabel}>{f.why}</Text>
                <View style={styles.track}><View style={[styles.fill, { width: `${Math.round(f.share * 100)}%` }]} /></View>
              </View>
            ))}
            <Text style={styles.meta}>{e.method}</Text>
          </View>
        ) : null}
      </Panel>
      <Panel title="What if we fix it?">
        <View style={styles.pad}>
          <View style={styles.wrap}>
            {FIXES.map((f) => (
              <Pressable key={f} style={styles.btn} accessibilityRole="button" onPress={async () => setWi(await riskApi.whatIf([id], [f]))}>
                <Text style={styles.btnText}>{FIX_LABEL[f]}</Text>
              </Pressable>
            ))}
          </View>
          {wi ? (
            <View style={{ gap: 4 }}>
              <Text style={styles.body}>{`${wi.fixes.map((f) => FIX_LABEL[f]).join(' + ')}: ${wi.entity[0]?.before} → ${wi.entity[0]?.after} on this device; ${wi.risk_removed_total} risk points removed across the grid (${wi.risk_removed_scope} in your scope).`}</Text>
              {wi.most_changed.slice(0, 5).map((m) => <Text key={m.device_id} style={styles.meta}>{`${m.device_id} −${m.delta}`}</Text>)}
              {perms.includes('risk:apply') ? (
                <Pressable style={[styles.btn, styles.primary]} accessibilityRole="button" onPress={async () => {
                  try {
                    await withStepUp(() => riskApi.apply(id, wi.fixes));
                    setMsg('Recorded as applied. Scores updated.');
                    await qc.invalidateQueries({ queryKey: ['risk'] });
                  } catch { setMsg('Not applied.'); }
                }}>
                  <Text style={[styles.btnText, { color: '#000000' }]}>Record this fix as applied</Text>
                </Pressable>
              ) : null}
              {msg ? <Text style={styles.meta}>{msg}</Text> : null}
            </View>
          ) : <Text style={styles.meta}>Each fix re-scores the whole attack graph, so the effect on neighbours shows too.</Text>}
        </View>
      </Panel>
      <Panel title="Fix first (risk removed per unit of effort)" loading={rec.isPending} error={rec.isError}>
        <View style={styles.pad}>
          {(rec.data?.fixes ?? []).map((r, i) => (
            <Text key={i} style={styles.body}>{`${i + 1}. ${FIX_LABEL[r.fix]} on ${r.device_id}${r.is_upstream_chokepoint ? ' (a device upstream that many attack paths pass through)' : ''}: removes ${r.risk_removed} risk points for effort ${r.cost}`}</Text>
          ))}
          {(rec.data?.vendor_remediations ?? []).slice(0, 5).map((v, i) => (
            <Text key={`v${i}`} style={styles.meta}>{`${v.cve} · ${v.category}: ${v.details?.slice(0, 160)}`}</Text>
          ))}
        </View>
      </Panel>
      <Panel title="If this is lost: essential services by hours of backup" loading={blast.isPending} error={blast.isError} provenance="inferred">
        <View style={styles.pad}>
          <Text style={styles.body}>{`${blast.data?.essential_sites ?? 0} essential sites fed from this substation; ${blast.data?.lost_immediately ?? 0} lose service immediately${blast.data?.mw_lost_estimated ? `; ~${blast.data.mw_lost_estimated} MW (estimated)` : ''}.`}</Text>
          {(blast.data?.timeline ?? []).slice(0, 12).map((t, i) => <Text key={i} style={styles.meta}>{`+${t.t_hours} h · ${t.sector} · ${t.kind} · ${t.name || 'unnamed'}`}</Text>)}
          <Text style={styles.meta}>{blast.data?.method}</Text>
        </View>
      </Panel>
      <Panel title="Isolate this device">
        <View style={styles.pad}><IsolatePanel id={id} /></View>
      </Panel>
      <Panel title="If it is breached: response options (expected loss)" loading={resp.isPending} error={resp.isError}>
        <View style={styles.pad}>
          {Object.entries(resp.data?.expected_loss ?? {}).map(([k, v]) => (
            <Text key={k} style={[styles.body, resp.data?.recommended === k && { fontFamily: 'IBMPlexSans_600SemiBold' }]}>
              {`${k === resp.data?.recommended ? '◆ ' : '  '}${k.replace(/_/g, ' ')}: ${v.toFixed(0)}`}
            </Text>
          ))}
          <Text style={styles.meta}>{`RL policy (M32): ${resp.data?.M32?.status ?? 'not trained'}. Every action needs operator approval.`}</Text>
        </View>
      </Panel>
    </View>
  );
}

const CLASS_NAME: Record<string, string> = {
  ems_scada: 'EMS / SCADA server', rtu: 'Substation RTU', ied: 'Protection relay', pmu: 'Phasor unit (PMU)', hmi: 'Operator HMI',
  historian: 'Historian', jump_host: 'Jump host', vendor_vpn: 'Vendor VPN', transformer_monitor: 'Transformer monitor',
  water_plc: 'Water PLC', water_rtu: 'Water RTU', transport_scada: 'Transit SCADA', cctv_nvr: 'CCTV recorder', iccc_server: 'City command centre',
  ami_hes: 'Meter head-end', dt_meter: 'DT meter', feeder_meter_agg: 'Feeder meter', cloud_workload: 'Portal workload',
};

export function RiskScreen() {
  const [pick, setPick] = useState<string | null>(null);
  const top = useQuery({ queryKey: ['risk', 'top'], queryFn: () => riskApi.top(40), refetchInterval: 30_000 });
  const sum = useQuery({ queryKey: ['risk', 'summary'], queryFn: riskApi.summary, refetchInterval: 60_000 });
  const paths = useQuery({ queryKey: ['risk', 'paths', pick], queryFn: () => riskApi.paths(pick ?? undefined) });
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="risk">
      <Text style={styles.h1} role="heading" aria-level={1}>What to fix first</Text>
      <Text style={styles.meta}>{sum.data ? `Devices ranked by cyber risk (how likely an attacker reaches them × what fails if they do). ${sum.data.devices.toLocaleString('en-IN')} devices: ${sum.data.red} high risk, ${sum.data.amber} elevated, ${sum.data.kev_devices} with a known-exploited CVE, ${sum.data.exposed_devices.toLocaleString('en-IN')} internet-exposed. Open one for why, what-if and the fix.` : ' '}</Text>
      <View style={styles.cols}>
        <View style={styles.left}>
          <Panel title="Highest risk in scope" provenance="simulated" loading={top.isPending} error={top.isError} skeletonHeight={400}>
            <View style={styles.pad}>
              {(top.data?.items ?? []).map((r, i) => (
                <Pressable key={r.device_id} onPress={() => setPick(r.device_id)} style={[styles.row, pick === r.device_id && styles.active]} accessibilityRole="button">
                  <Text style={styles.rank}>{i + 1}</Text>
                  <RagMark rag={r.rag} compact />
                  <View style={{ flex: 1, minWidth: 0 }}>
                    <Text style={styles.title} numberOfLines={1}>{`${CLASS_NAME[r.class] ?? r.class.replace(/_/g, ' ')}  ${r.device_id}`}</Text>
                    <View style={styles.track}><View style={[styles.fill, { width: `${r.score}%` }]} /></View>
                    <Text style={styles.meta}>{`Risk ${r.score} in ${r.sldc_code && r.sldc_code !== 'None' ? r.sldc_code : 'a national control centre'}${r.kev ? ', known-exploited CVE' : ''}${r.internet_exposed ? ', internet-exposed' : ''}${r.chokepoint > 0 ? `, on ${Math.round(r.chokepoint * 100)}% of attack paths` : ''}`}</Text>
                  </View>
                </Pressable>
              ))}
            </View>
          </Panel>
          <Panel title={pick ? `Attack paths to ${pick}` : 'Most likely attack paths to crown jewels'} loading={paths.isPending} error={paths.isError} provenance="inferred">
            <View style={styles.pad}>
              {(paths.data?.paths ?? []).slice(0, 8).map((p, i) => (
                <View key={i} style={{ marginBottom: 8 }}>
                  <Text style={styles.body}>{`${(p.probability * 100).toFixed(2)}% · ${p.nodes.length - 1} hops`}</Text>
                  <Text style={styles.meta}>{p.nodes.join(' → ')}</Text>
                </View>
              ))}
              {paths.data && !paths.data.paths.length ? <Text style={styles.body}>No path found from the internet or vendor access.</Text> : null}
              <Text style={styles.meta}>{paths.data?.method}</Text>
            </View>
          </Panel>
        </View>
        <View style={styles.right}>{pick ? <Device id={pick} /> : <Panel title="Select a device to see why, what-if and response" />}</View>
      </View>
    </ScrollView>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 16, xl: 28 }, paddingVertical: 24, gap: 18 },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 26, xl: 32 } },
  cols: { flexDirection: { xs: 'column', xl: 'row' }, gap: 16 },
  left: { flex: { xl: 5 }, gap: 16, minWidth: 0 },
  right: { flex: { xl: 7 }, minWidth: 0 },
  pad: { paddingHorizontal: 14, paddingBottom: 12, gap: 4 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 8, minHeight: 48, paddingVertical: 4, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  active: { backgroundColor: theme.colors.well },
  rank: { width: 22, color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 12, fontVariant: ['tabular-nums'] },
  title: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  body: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14 },
  big: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 32, fontVariant: ['tabular-nums'] },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  inline: { flexDirection: 'row', alignItems: 'center', gap: 10, flexWrap: 'wrap' },
  bar: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  barLabel: { width: 230, color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  track: { flex: 1, height: 6, backgroundColor: theme.colors.well, borderRadius: 3, minWidth: 40 },
  fill: { height: 6, backgroundColor: theme.focus, borderRadius: 3 },
  wrap: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  btn: { minHeight: 40, paddingHorizontal: 12, justifyContent: 'center', borderRadius: theme.radius.tile, borderWidth: 1,
         borderColor: theme.colors.rule, backgroundColor: theme.colors.well, alignSelf: 'flex-start' },
  primary: { backgroundColor: theme.focus, borderColor: theme.focus },
  btnText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
}));
