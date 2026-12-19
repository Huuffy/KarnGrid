/**
 * Real attacks: attacks that really happened on traffic systems, water utilities, smart meters,
 * city portals and power grids. For each: what happened, how Karñ would identify every step, which weakness it used
 * (and how many of our own devices share it, live), how to mitigate, and a replay of the same technique on the
 * digital twin with real labelled data. Facts and sources: config/real_attacks.yaml.
 */
import { useQuery } from '@tanstack/react-query';
import { router } from 'expo-router';
import { useState } from 'react';
import { Linking, Pressable, ScrollView, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { withStepUp } from '../../components/ui/StepUp';
import { http } from '../../lib/api/client';
import { ReplayTheatre, type Narration } from './ReplayTheatre';
import { useSession } from '../../stores/session';
import { domainParam, targetInfo, useTarget, type Target } from '../../stores/target';

interface Step { stage: string; what: string; technique?: string; technique_name?: string; technique_current?: string }
interface Attack {
  id: string; title: string; target: string; date: string; where: string; kind: 'attack' | 'research_demonstration';
  summary: string; impact: string; steps: Step[];
  identify: { signal: string; by: string; kind: string }[];
  prevent: { weakness: string; control: string; flag?: string }[];
  mitigate: string[]; isolation_level: string; certin_category: number;
  replay: { scenario: string; why: string; narration?: Narration };
  sources: { name: string; url: string }[]; caveat?: string;
  exposure_live: { devices: number; with_weakness: number; flags: string[]; classes: string[] };
}

const FLAG_WORDS: Record<string, string> = {
  exposed: 'reachable from the internet', default_creds: 'still on default passwords', vendor_remote: 'open to vendor remote access',
  unsigned_fw: 'running unsigned firmware', has_cves: 'carrying known vulnerabilities', kev: 'carrying a known-exploited CVE',
};
const LEVEL_WORDS: Record<string, string> = {
  L1: 'L1, cut its access', L2: 'L2, block it on the network', L3: 'L3, block commands and keep monitoring', L4: 'L4, send a crew to disconnect',
};
const KIND_WORDS: Record<string, string> = { rule: 'Rule', model: 'Model', correlation: 'Correlation' };
const errText = (e: unknown) => JSON.stringify((e as { response?: { data?: { detail?: unknown } } }).response?.data?.detail ?? 'failed');

function Detail({ a }: { a: Attack }) {
  const { theme } = useUnistyles();
  const perms = new Set(useSession((s) => s.user?.permissions) ?? []);
  const [msg, setMsg] = useState<string | null>(null);
  const [judgeRun, setJudgeRun] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const e = a.exposure_live;
  const pct = e.devices ? Math.round((100 * e.with_weakness) / e.devices) : 0;
  const replayLive = async () => {
    try {
      setStarting(true);
      await withStepUp(async () => (await http.post(`/simulator/scenario/${a.replay.scenario}/start`)).data);
      setMsg(null);
    } catch (err) {
      setMsg(`Not started: ${errText(err)}`);
    }
  };
  const replayJudge = async () => {
    try {
      const r = (await http.post<{ run_id: string }>('/judge/judge/runs', { scenario: a.replay.scenario })).data;
      setJudgeRun(r.run_id);
      setMsg(null);
    } catch (err) {
      setMsg(`Not started: ${errText(err)}`);
    }
  };
  const Section = ({ n, title, sub }: { n: number; title: string; sub: string }) => (
    <View style={styles.secHead}>
      <View style={styles.secNum}><Text style={styles.secNumText}>{n}</Text></View>
      <View style={{ flex: 1, gap: 2 }}>
        <Text style={styles.h2}>{title}</Text>
        <Text style={styles.meta}>{sub}</Text>
      </View>
    </View>
  );
  return (
    <View style={{ gap: 26 }} testID="attack-detail">
      <View style={{ gap: 6 }}>
        <Text style={styles.h1}>{a.title}</Text>
        <Text style={styles.meta}>{`${a.date} · ${a.where}${a.kind === 'research_demonstration' ? ' · research demonstration, not a criminal attack' : ''}`}</Text>
      </View>

      <View style={styles.sec}>
        <Section n={1} title="What happened" sub="The real incident, from public sources" />
        <Text style={styles.body}>{a.summary}</Text>
        <Text style={styles.impact}>{`Impact: ${a.impact}`}</Text>
        <View style={styles.chain}>
          {a.steps.map((st, i) => (
            <View key={i} style={styles.chainItem}>
              {i ? <Text style={styles.arrow}>→</Text> : null}
              <View style={styles.chainBox}>
                <Text style={styles.chainStage}>{st.stage}</Text>
                <Text style={styles.cell}>{st.what}</Text>
                {st.technique ? <Text style={styles.meta}><Text style={styles.mono}>{st.technique_current ?? st.technique}</Text>{`  ${st.technique_name ?? ''}`}</Text> : null}
              </View>
            </View>
          ))}
        </View>
      </View>

      <View style={styles.sec}>
        <Section n={2} title="Could it happen to us?" sub="The weakness it used, how many of our devices share it today, and the fix" />
        <View style={styles.exposureRow}>
          <View style={styles.exposure}>
            <Text style={styles.big}>{e.with_weakness.toLocaleString('en-IN')}</Text>
            <Text style={styles.cell}>
              {`of our ${e.devices.toLocaleString('en-IN')} ${e.classes.map((c) => c.replace(/_/g, ' ')).join(', ')} devices (${pct}%) are ${e.flags.map((f) => FLAG_WORDS[f] ?? f).join(' and ') || 'exposed the same way'}.`}
            </Text>
            <View style={styles.pctTrack}><View style={[styles.pctFill, { width: `${pct}%` }]} /></View>
            <Pressable onPress={() => { useTarget.getState().setTarget(a.target as Target); router.navigate('/register'); }} style={styles.link}>
              <Text style={styles.linkText}>Open them in the asset register →</Text>
            </Pressable>
          </View>
          <View style={{ flex: 1, gap: 6 }}>
            {a.prevent.map((x, i) => (
              <View key={i} style={styles.item}>
                <Text style={styles.cell}>{x.weakness}</Text>
                <Text style={styles.by}>{`Fix: ${x.control}`}</Text>
              </View>
            ))}
          </View>
        </View>
      </View>

      <View style={[styles.sec, styles.replay]}>
        <Section n={3} title="Watch Karñ defend it" sub={`A live demo on the digital twin: real labelled attack data (${a.replay.why.toLowerCase()}) on simulated devices at real sites. Nothing touches live equipment.`} />
        {a.replay.narration ? <Text style={styles.body}>{a.replay.narration.intro}</Text> : null}
        {perms.has('scenario:run') ? (
          <View style={styles.row}>
            <Pressable onPress={replayLive} style={styles.btnGold} testID="replay-live"><Text style={styles.btnGoldText}>▶ Start the demo</Text></Pressable>
            <Pressable onPress={replayJudge} style={styles.btn} testID="replay-judge"><Text style={styles.btnText}>Run it as an attack-and-defend test (Red/Blue/Judge)</Text></Pressable>
          </View>
        ) : <Text style={styles.meta}>Starting a demo needs the administrator role; you can watch one already running.</Text>}
        {msg ? <Text style={styles.cell} role="status">{msg}</Text> : null}
        <ReplayTheatre scenario={a.replay.scenario} narration={a.replay.narration} judgeRunId={judgeRun} running={starting} />
      </View>

      <View style={styles.sec}>
        <Section n={4} title="How to respond" sub={`Isolate at ${LEVEL_WORDS[a.isolation_level] ?? a.isolation_level}. CERT-In category ${a.certin_category}: report within 6 hours.`} />
        {a.mitigate.map((m, i) => (
          <View key={i} style={styles.item}><Text style={styles.cell}>{`${i + 1}. ${m}`}</Text></View>
        ))}
        <View style={styles.row}>
          <Pressable onPress={() => { useTarget.getState().setTarget(a.target as Target); router.navigate('/respond'); }} style={styles.btn}>
            <Text style={styles.btnText}>Work the alerts in Respond →</Text>
          </Pressable>
          <Pressable onPress={() => router.navigate('/certin')} style={styles.btn}><Text style={styles.btnText}>Open the CERT-In report →</Text></Pressable>
        </View>
        <Text style={styles.meta}>{`What fires in Karñ: ${a.identify.map((x) => `${x.signal} (${KIND_WORDS[x.kind] ?? x.kind}: ${x.by})`).join('; ')}.`}</Text>
      </View>

      <View style={{ gap: 4 }}>
        <Text style={styles.h2}>Sources</Text>
        {a.sources.map((s) => (
          <Pressable key={s.url} onPress={() => Linking.openURL(s.url)} accessibilityRole="link">
            <Text style={styles.linkText}>{s.name}</Text>
          </Pressable>
        ))}
        {a.caveat ? <Text style={styles.meta}>{`Note: ${a.caveat}`}</Text> : null}
      </View>
    </View>
  );
}

export function AttacksScreen() {
  const target = useTarget((s) => s.target);
  const dom = domainParam(target);
  const q = useQuery({ queryKey: ['attacks', 'library', target], queryFn: async () => (await http.get<{ attacks: Attack[] }>('/assets/attacks/library', { params: { domain: dom } })).data.attacks, staleTime: 300_000 });
  const [pick, setPick] = useState<string | null>(null);
  const list = q.data ?? [];
  const cur = list.find((a) => a.id === pick) ?? list[0];
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="attacks">
      <View style={{ gap: 4 }}>
        <Text style={styles.h1} role="heading" aria-level={1}>{target === 'all' ? 'Real attacks' : `Real attacks: ${targetInfo(target).label}`}</Text>
        <Text style={styles.dim}>Attacks that really happened on systems like ours. For each one: how Karñ identifies every step, which weakness it used and how many of our devices share it today, and how to mitigate it.</Text>
      </View>
      {q.isError ? <Text style={styles.dim}>The attack library could not be loaded (assets service).</Text> : null}
      <View style={styles.split}>
        <View style={styles.listCol}>
          {list.map((a) => (
            <Pressable key={a.id} onPress={() => setPick(a.id)} style={[styles.card, cur?.id === a.id && styles.cardOn]} testID={`atk-${a.id}`}>
              <Text style={styles.cardTarget}>{targetInfo(a.target as Target).label}</Text>
              <Text style={styles.cell}>{a.title}</Text>
              <Text style={styles.meta}>{`${a.date}${a.kind === 'research_demonstration' ? ', research demo' : ''}`}</Text>
              <Text style={styles.meta}>{`${a.exposure_live.with_weakness.toLocaleString('en-IN')} of our devices share its weakness`}</Text>
            </Pressable>
          ))}
        </View>
        <View style={styles.detailCol}>{cur ? <Detail key={cur.id} a={cur} /> : q.isPending ? <Text style={styles.dim}>Loading…</Text> : null}</View>
      </View>
    </ScrollView>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 16, xl: 28 }, paddingVertical: 24, gap: 22 },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 24, xl: 30 } },
  h2: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 17 },
  dim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  body: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 15, lineHeight: 23, maxWidth: 860 },
  impact: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 14, lineHeight: 21, maxWidth: 860 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14, lineHeight: 20 },
  mono: { color: theme.gold.text, fontFamily: theme.font.mono, fontSize: 12 },
  big: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 30, fontVariant: ['tabular-nums'] },
  split: { flexDirection: { xs: 'column', xl: 'row' }, gap: 28, alignItems: 'flex-start' },
  listCol: { flex: 1, minWidth: 0, width: '100%', maxWidth: { xl: 360 } },
  detailCol: { flex: 3, minWidth: 0, width: '100%' },
  card: { paddingVertical: 12, paddingHorizontal: 10, gap: 2, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  cardOn: { backgroundColor: theme.colors.well, borderLeftWidth: 2, borderLeftColor: theme.gold.base },
  cardTarget: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 12 },
  step: { flexDirection: 'row', gap: 14, paddingVertical: 6, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  sec: { gap: 12 },
  secHead: { flexDirection: 'row', gap: 12, alignItems: 'center', paddingBottom: 6, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  secNum: { width: 30, height: 30, borderRadius: 15, backgroundColor: theme.gold.base, alignItems: 'center', justifyContent: 'center' },
  secNumText: { color: '#000000', fontFamily: theme.font.sansSemi, fontSize: 15 },
  chain: { flexDirection: 'row', flexWrap: 'wrap', alignItems: 'stretch', rowGap: 10 },
  chainItem: { flexDirection: 'row', alignItems: 'center' },
  chainBox: { width: 230, gap: 3, padding: 10, borderWidth: 1, borderColor: theme.colors.rule, backgroundColor: theme.colors.panel },
  chainStage: { color: theme.gold.text, fontFamily: theme.font.sansSemi, fontSize: 12 },
  arrow: { color: theme.gold.base, fontSize: 18, paddingHorizontal: 6 },
  exposureRow: { flexDirection: { xs: 'column', xl: 'row' }, gap: 18 },
  pctTrack: { height: 8, backgroundColor: theme.colors.ink, marginTop: 4 },
  pctFill: { height: 8, backgroundColor: theme.rag.crit },
  stepNo: { width: 22, color: theme.gold.text, fontFamily: theme.font.sansSemi, fontSize: 15 },
  three: { flexDirection: { xs: 'column', xl: 'row' }, gap: 24, alignItems: 'flex-start' },
  col: { flex: 1, minWidth: 0, gap: 8, width: '100%' },
  colHead: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 17, borderTopWidth: 3, paddingTop: 8 },
  item: { gap: 2, paddingVertical: 6, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  by: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  exposure: { gap: 4, padding: 12, backgroundColor: theme.colors.well, borderRadius: theme.radius.tile },
  link: { paddingTop: 4 },
  linkText: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 13, textDecorationLine: 'underline' },
  replay: { gap: 8, padding: 16, borderWidth: 1, borderColor: theme.gold.deep, borderRadius: theme.radius.tile },
  row: { flexDirection: 'row', flexWrap: 'wrap', gap: 10 },
  btn: { minHeight: 38, paddingHorizontal: 14, justifyContent: 'center', borderRadius: theme.radius.tile, borderWidth: 1, borderColor: theme.colors.rule, backgroundColor: theme.colors.well },
  btnText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  btnGold: { minHeight: 38, paddingHorizontal: 14, justifyContent: 'center', borderRadius: theme.radius.tile, backgroundColor: theme.gold.base },
  btnGoldText: { color: '#000000', fontFamily: theme.font.sansSemi, fontSize: 13 },
}));
