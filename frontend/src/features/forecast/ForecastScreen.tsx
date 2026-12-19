/**
 * S15 Forecast and diversion: 48 h fan (P10–P90 band, P50 line) on real PSP demand, and the two-stage LP
 * diversion plan with before/after unserved MW as two numbers, corridor flows sized by MW, protected feeders.
 */
import { useQuery } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { Pressable, ScrollView, Text, TextInput, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import EChart from '../../components/charts/EChart';
import { Panel } from '../../components/ui/Panel';
import { withStepUp } from '../../components/ui/StepUp';
import { riskApi, type Diversion } from '../../lib/api/ops';
import { useSession } from '../../stores/session';

export function ForecastScreen() {
  const { theme } = useUnistyles();
  const user = useSession((s) => s.user);
  const fc = useQuery({ queryKey: ['risk', 'forecast'], queryFn: riskApi.forecast, staleTime: 15 * 60_000 });
  const [state, setState] = useState(user?.scope.level === 'area' ? user.scope.code : 'MH');
  const [mw, setMw] = useState('3000');
  const [plan, setPlan] = useState<Diversion | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const option = useMemo(() => {
    const pts = fc.data?.points ?? [];
    const x = pts.map((p) => Date.parse(p.ts));
    return {
      animation: false,
      grid: { left: 64, right: 16, top: 16, bottom: 32 },
      tooltip: { trigger: 'axis' },
      xAxis: { type: 'time', axisLabel: { color: theme.colors.textDim } },
      yAxis: { type: 'value', scale: true, name: 'MW', axisLabel: { color: theme.colors.textDim, formatter: (v: number) => `${Math.round(v / 1000)}k` },
               splitLine: { lineStyle: { color: theme.colors.rule } } },
      series: [
        { name: 'P10', type: 'line', stack: 'band', symbol: 'none', lineStyle: { opacity: 0 }, data: pts.map((p, i) => [x[i], p.p10]) },
        { name: 'P10–P90', type: 'line', stack: 'band', symbol: 'none', lineStyle: { opacity: 0 }, areaStyle: { color: theme.focus, opacity: 0.18 },
          data: pts.map((p, i) => [x[i], p.p90 - p.p10]) },
        { name: 'P50', type: 'line', symbol: 'none', lineStyle: { color: theme.focus, width: 2 }, data: pts.map((p, i) => [x[i], p.p50]) },
      ],
    };
  }, [fc.data, theme]);

  const run = async () => {
    setBusy(true);
    setMsg(null);
    try {
      setPlan(await riskApi.diversion({ [state.toUpperCase()]: Number(mw) || 0 }));
    } catch {
      setMsg('Could not compute a plan.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="forecast">
      <Text style={styles.h1} role="heading" aria-level={1}>Forecast and power diversion</Text>
      <Panel title="All-India demand, next 48 hours" provenance="inferred" provenanceDetail={fc.data?.method} loading={fc.isPending} error={fc.isError} skeletonHeight={280}>
        <View style={styles.pad}>
          <EChart option={option} height={280} label="48 hour demand forecast fan chart" testID="fan" />
          <Text style={styles.meta}>{fc.data ? `${fc.data.source} until ${fc.data.data_until.slice(0, 16)}; method: ${fc.data.method}` : ''}</Text>
        </View>
      </Panel>
      <Panel title="Divert power to cover a shortfall" provenance="inferred" provenanceDetail="corridor capacities estimated from real inter-state lines">
        <View style={styles.pad}>
          <View style={styles.form}>
            <Text style={styles.body}>Shortfall in</Text>
            <TextInput value={state} onChangeText={setState} style={styles.input} autoCapitalize="characters" maxLength={3} accessibilityLabel="state code" />
            <Text style={styles.body}>of</Text>
            <TextInput value={mw} onChangeText={setMw} style={styles.input} keyboardType="numeric" accessibilityLabel="megawatts" />
            <Text style={styles.body}>MW</Text>
            <Pressable onPress={run} disabled={busy} style={styles.btn} accessibilityRole="button" testID="plan">
              <Text style={styles.btnText}>{busy ? 'Solving…' : 'Plan diversion'}</Text>
            </Pressable>
          </View>
          {plan ? (
            <View style={{ gap: 6 }}>
              <View style={styles.nums}>
                <View><Text style={styles.big}>{`${mw} MW`}</Text><Text style={styles.meta}>shortfall before</Text></View>
                <View><Text style={styles.big}>{`${plan.stage1_unserved_mw} MW`}</Text><Text style={styles.meta}>still unserved after diversion</Text></View>
                <View><Text style={styles.big}>{`${plan.stage2_transfer_mw} MW`}</Text><Text style={styles.meta}>moved over corridors</Text></View>
              </View>
              {plan.flows.slice(0, 12).map((f, i) => (
                <View key={i} style={styles.flow}>
                  <Text style={styles.body}>{`${f.from} → ${f.to}`}</Text>
                  <View style={styles.track}><View style={[styles.fill, { width: `${Math.min(100, f.loading_pct ?? 0)}%` }]} /></View>
                  <Text style={styles.meta}>{`${f.mw} MW of ~${f.capacity_mw_estimated}`}</Text>
                </View>
              ))}
              {(plan.shed_plan ?? []).map((s) => (
                <Text key={s.state} style={styles.body}>{`Shed ${s.shed_mw} MW in ${s.state} over ${s.n_feeders} feeders; ${s.protected_feeders_skipped} feeders protected (hospitals, water).`}</Text>
              ))}
              <Text style={styles.meta}>{`${plan.network_check}. ${plan.baseline_source}.`}</Text>
              {user?.permissions.includes('diversion:approve') ? (
                <Pressable style={[styles.btn, styles.primary]} accessibilityRole="button" onPress={async () => {
                  try {
                    const r = (await withStepUp(() => riskApi.approve(plan.plan_id))) as { tasks_for: string[] };
                    setMsg(`Approved. Tasks sent to ${r.tasks_for.join(', ') || 'no importing SLDC'}.`);
                  } catch { setMsg('Not approved.'); }
                }}>
                  <Text style={[styles.btnText, { color: '#000000' }]}>Approve plan</Text>
                </Pressable>
              ) : null}
            </View>
          ) : null}
          {msg ? <Text style={styles.meta} role="status">{msg}</Text> : null}
        </View>
      </Panel>
    </ScrollView>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 16, xl: 28 }, paddingVertical: 24, gap: 18 },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 26, xl: 32 } },
  pad: { paddingHorizontal: 14, paddingBottom: 12, gap: 8 },
  body: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  big: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 24, fontVariant: ['tabular-nums'] },
  nums: { flexDirection: 'row', flexWrap: 'wrap', gap: 24 },
  form: { flexDirection: 'row', alignItems: 'center', flexWrap: 'wrap', gap: 8 },
  input: { minHeight: 40, minWidth: 70, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: theme.radius.tile, color: theme.colors.text,
           paddingHorizontal: 8, fontFamily: theme.font.sans, backgroundColor: theme.colors.well },
  flow: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  track: { flex: 1, height: 8, backgroundColor: theme.colors.well, borderRadius: 4 },
  fill: { height: 8, backgroundColor: theme.focus, borderRadius: 4 },
  btn: { minHeight: 40, paddingHorizontal: 14, justifyContent: 'center', borderRadius: theme.radius.tile, borderWidth: 1,
         borderColor: theme.colors.rule, backgroundColor: theme.colors.well, alignSelf: 'flex-start' },
  primary: { backgroundColor: theme.focus, borderColor: theme.focus },
  btnText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
}));
