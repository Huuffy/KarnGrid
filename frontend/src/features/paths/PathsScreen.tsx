/**
 * Attack paths (S9): how an attacker reaches our crown jewels (EMS/SCADA, historians, water PLCs, AMI head-ends,
 * ICCC, PMUs) from the internet or a vendor VPN. k-shortest paths on the fleet attack graph (edge weight
 * -log p_exploit), drawn as a chain and on the map; blast radius if the target falls; what-if on the path's hops.
 */
import { useMutation, useQuery } from '@tanstack/react-query';
import { router } from 'expo-router';
import { useMemo, useState } from 'react';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import GridMap from '../../components/map/GridMap';
import { commandApi } from '../../lib/api/command';
import { riskApi, type AttackPath } from '../../lib/api/ops';
import type { User } from '../../lib/api/types';

const FIXES = [
  { key: 'patch', label: 'Patch' }, { key: 'segment', label: 'Segment network' }, { key: 'rotate_creds', label: 'Rotate credentials' },
  { key: 'monitor', label: 'Add monitoring' }, { key: 'isolate', label: 'Isolate' },
];
const EDGE: Record<string, string> = {
  exposure: 'internet-exposed', control: 'control link', remote: 'vendor remote access', lateral: 'same network zone',
  supply: 'feeds power to', electrical: 'electrical line', vpn: 'VPN',
};
const pct = (p: number) => (p >= 0.01 ? `${(p * 100).toFixed(1)}%` : `${(p * 100).toFixed(2)}%`);
const short = (id: string) => (id === 'INTERNET' ? 'Internet' : id === 'external' ? 'outside your scope' : id);
const goDev = (id: string) => id.startsWith('DEV-') && router.push({ pathname: '/grid', params: { n: 'DEV:' + id, tab: 'exposure' } });

function Chain({ p }: { p: AttackPath }) {
  const { theme } = useUnistyles();
  return (
    <View style={styles.chain} testID="path-chain">
      {p.nodes.map((nd, i) => (
        <View key={nd + i} style={styles.chainItem}>
          {i ? (
            <View style={styles.edge}>
              <Text style={styles.edgeArrow}>→</Text>
              <Text style={styles.edgeText}>{`${EDGE[p.edges[i - 1]?.kind] ?? p.edges[i - 1]?.kind} · ${pct(p.edges[i - 1]?.p ?? 0)}`}</Text>
            </View>
          ) : null}
          <Pressable onPress={() => goDev(nd)} style={[styles.node, i === p.nodes.length - 1 && { borderColor: theme.rag.crit }, i === 0 && { borderColor: theme.rag.warn }]}
            accessibilityRole={nd.startsWith('DEV-') ? 'link' : undefined}>
            <Text style={nd.startsWith('DEV-') ? styles.mono : styles.cell}>{short(nd)}</Text>
          </Pressable>
        </View>
      ))}
    </View>
  );
}

export function PathsScreen({ user }: { user: User }) {
  const { theme, rt } = useUnistyles();
  const q = useQuery({ queryKey: ['paths'], queryFn: () => riskApi.paths(), staleTime: 5 * 60_000 });
  const byTarget = useMemo(() => {
    const m = new Map<string, AttackPath[]>();
    for (const p of q.data?.paths ?? []) m.set(p.target, [...(m.get(p.target) ?? []), p]);
    return [...m.entries()].sort((a, b) => b[1][0].probability - a[1][0].probability);
  }, [q.data]);
  const [sel, setSel] = useState<{ t: string; i: number } | null>(null);
  const target = sel?.t ?? byTarget[0]?.[0];
  const tq = useQuery({ queryKey: ['paths', target], queryFn: () => riskApi.paths(target), enabled: !!target, staleTime: 5 * 60_000 });
  const paths = tq.data?.paths ?? byTarget.find(([t]) => t === target)?.[1] ?? [];
  const path = paths[sel && sel.t === target ? sel.i : 0];
  const ids = useMemo(() => [...new Set(paths.flatMap((p) => p.nodes).filter((x) => x.startsWith('DEV-')))], [paths]);
  const loc = useQuery({ queryKey: ['locate', ids.join(',')], queryFn: () => commandApi.locate(ids), enabled: ids.length > 0, staleTime: 5 * 60_000 });
  const where = useMemo(() => new Map((loc.data ?? []).map((d) => [d.device_id, d])), [loc.data]);
  const blast = useQuery({ queryKey: ['blast', target], queryFn: () => riskApi.blast(target!), enabled: !!target, staleTime: 5 * 60_000 });
  const [fixes, setFixes] = useState<string[]>(['patch', 'segment']);
  const hops = path ? path.nodes.filter((x) => x.startsWith('DEV-') && x !== path.target) : [];
  const wi = useMutation({ mutationFn: () => riskApi.whatIf(hops, fixes) });

  const lines = useMemo(() => paths.map((p, k) => {
    const pts = p.nodes.map((x) => where.get(x)).filter(Boolean) as { lon: number; lat: number }[];
    const coords: number[] = [];
    for (let i = 1; i < pts.length; i++) coords.push(pts[i - 1].lon, pts[i - 1].lat, pts[i].lon, pts[i].lat);
    const on = p === path;
    return { key: `p${k}`, color: on ? theme.rag.crit : theme.gold.deep, coords, width: on ? 3 : 1.5, alpha: on ? 255 : 120 };
  }), [paths, path, where, theme]);
  const points = useMemo(() => [
    { key: 'hops', color: theme.rag.warn, radius: 5, data: ids.filter((x) => x !== target).map((x) => where.get(x)).filter(Boolean).map((d) => ({ device_id: d!.device_id, label: `${d!.name ?? d!.device_id} (${d!.class})`, lon: d!.lon, lat: d!.lat })) },
    { key: 'target', color: theme.rag.crit, radius: 9, ring: true, data: target && where.get(target) ? [{ device_id: target, label: `Target: ${where.get(target)!.name ?? target}`, lon: where.get(target)!.lon, lat: where.get(target)!.lat }] : [] },
  ], [ids, where, target, theme]);

  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="paths">
      <View style={{ gap: 2 }}>
        <Text style={styles.h1} role="heading" aria-level={1}>Attack paths</Text>
        <Text style={styles.dim}>How an attacker reaches the crown jewels (control centres, historians, water PLCs, AMI head-ends, city ICCC, PMUs) from the internet or a vendor VPN. Each hop carries its exploit probability; the path probability is their product.</Text>
      </View>
      <View style={styles.split}>
        <View style={styles.listCol}>
          <View style={styles.blockHead}>
            <Text style={styles.h2}>Most reachable targets</Text>
            <Text style={styles.dim}>{q.isLoading ? 'Computing paths on the attack graph…' : q.isError ? 'Paths unavailable' : q.data?.method}</Text>
          </View>
          {byTarget.map(([t, ps]) => (
            <Pressable key={t} onPress={() => setSel({ t, i: 0 })} style={[styles.tRow, t === target && styles.tOn]} accessibilityRole="button" aria-pressed={t === target} testID="path-target">
              <Text style={[styles.prob, { color: ps[0].probability > 0.1 ? theme.rag.crit : ps[0].probability > 0.01 ? theme.rag.warn : theme.colors.textDim }]}>{pct(ps[0].probability)}</Text>
              <View style={{ flex: 1, gap: 2 }}>
                <Text style={styles.mono}>{t}</Text>
                <Text style={styles.meta}>{`${ps.length} paths · best from ${short(ps[0].source)} in ${ps[0].nodes.length - 1} hops`}</Text>
              </View>
            </Pressable>
          ))}
        </View>
        <View style={styles.mapCol}>
          <View style={styles.mapWrap}>
            <GridMap key={rt.themeName} themeName={rt.themeName === 'light' ? 'light' : 'dark'} scope={user.scope} showSubstations={false}
              lines={lines} points={points} onSelectPoint={(_k, it) => goDev(it.device_id)} testID="paths-map" />
          </View>
          <Text style={styles.meta}>Red line: the selected path. Gold: the other paths to this target. Internet and VPN hops have no map position.</Text>
        </View>
      </View>
      {target ? (
        <View style={styles.block}>
          <View style={styles.blockHead}>
            <Text style={styles.h2}>{`Paths to ${target}`}</Text>
            <View style={styles.inline}>
              {paths.map((p, i) => (
                <Pressable key={i} onPress={() => setSel({ t: target, i })} style={[styles.chip, p === path && styles.chipOn]} accessibilityRole="button">
                  <Text style={styles.chipText}>{`${short(p.source)} · ${pct(p.probability)}`}</Text>
                </Pressable>
              ))}
            </View>
          </View>
          {path ? <Chain p={path} /> : <Text style={styles.dim}>{tq.isLoading ? 'Loading…' : 'No path found.'}</Text>}
        </View>
      ) : null}
      <View style={styles.split}>
        <View style={styles.half}>
          <View style={styles.blockHead}>
            <Text style={styles.h2}>Break the path: what-if</Text>
            <Text style={styles.dim}>{`Apply fixes to the ${hops.length} intermediate hops and see how much fleet risk falls (nothing is changed until a fix is recorded).`}</Text>
          </View>
          <View style={styles.inline}>
            {FIXES.map((f) => (
              <Pressable key={f.key} onPress={() => setFixes((x) => (x.includes(f.key) ? x.filter((y) => y !== f.key) : [...x, f.key]))}
                style={[styles.chip, fixes.includes(f.key) && styles.chipOn]} accessibilityRole="checkbox" aria-checked={fixes.includes(f.key)}>
                <Text style={styles.chipText}>{f.label}</Text>
              </Pressable>
            ))}
            <Pressable disabled={!hops.length || !fixes.length || wi.isPending} onPress={() => wi.mutate()} style={[styles.btn, (!hops.length || !fixes.length) && { opacity: 0.5 }]} accessibilityRole="button" testID="whatif-run">
              <Text style={styles.btnText}>{wi.isPending ? 'Computing…' : 'Run what-if'}</Text>
            </Pressable>
          </View>
          {wi.data ? (
            <View style={{ gap: 4, paddingTop: 8 }}>
              <Text style={styles.cell}>{`Risk removed in your scope: ${wi.data.risk_removed_scope.toFixed(1)} · across the fleet: ${wi.data.risk_removed_total.toFixed(1)}`}</Text>
              {wi.data.most_changed.slice(0, 6).map((m) => (
                <Pressable key={m.device_id} onPress={() => goDev(m.device_id)}><Text style={styles.meta}>{`${m.device_id}: −${Math.abs(m.delta).toFixed(1)}`}</Text></Pressable>
              ))}
            </View>
          ) : null}
        </View>
        <View style={styles.half}>
          <View style={styles.blockHead}>
            <Text style={styles.h2}>If the target falls: blast radius</Text>
            <Text style={styles.dim}>{blast.data?.method ?? 'Loading…'}</Text>
          </View>
          {blast.data ? (
            <Text style={styles.cell}>{`${blast.data.essential_sites} essential sites downstream, ${blast.data.lost_immediately} lose power at once${blast.data.mw_lost_estimated != null ? `, about ${Math.round(blast.data.mw_lost_estimated)} MW` : ''}`}</Text>
          ) : null}
          {(blast.data?.timeline ?? []).slice(0, 10).map((t, i) => (
            <Text key={i} style={styles.meta}>{`after ${t.t_hours} h: ${t.name} (${t.sector}, ${t.kind})`}</Text>
          ))}
          {blast.data && !blast.data.timeline.length ? <Text style={styles.meta}>A control-system target: the loss is visibility and control of the devices it supervises, not supply at one site.</Text> : null}
        </View>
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
  mono: { color: theme.gold.text, fontFamily: theme.font.mono, fontSize: 12 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14 },
  split: { flexDirection: { xs: 'column', xl: 'row' }, gap: 28 },
  listCol: { flex: 2, minWidth: 0, gap: 4 },
  mapCol: { flex: 3, minWidth: 0, gap: 6 },
  half: { flex: 1, minWidth: 0, gap: 6 },
  mapWrap: { height: { xs: 320, xl: 480 }, borderWidth: 1, borderColor: theme.colors.rule, overflow: 'hidden' },
  block: { gap: 10 },
  blockHead: { gap: 6, paddingBottom: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  tRow: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingVertical: 9, paddingHorizontal: 6, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  tOn: { backgroundColor: theme.colors.well },
  prob: { width: 62, fontFamily: theme.font.sansSemi, fontSize: 16, fontVariant: ['tabular-nums'] },
  inline: { flexDirection: 'row', flexWrap: 'wrap', alignItems: 'center', gap: 6 },
  chip: { paddingHorizontal: 10, paddingVertical: 5, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 14 },
  chipOn: { borderColor: theme.gold.base, backgroundColor: theme.colors.well },
  chipText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  btn: { paddingHorizontal: 12, paddingVertical: 6, borderWidth: 1, borderColor: theme.gold.deep, borderRadius: 2 },
  btnText: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  chain: { flexDirection: 'row', flexWrap: 'wrap', alignItems: 'center', rowGap: 10 },
  chainItem: { flexDirection: 'row', alignItems: 'center' },
  node: { paddingHorizontal: 10, paddingVertical: 8, borderWidth: 1, borderColor: theme.colors.rule, backgroundColor: theme.colors.panel },
  edge: { alignItems: 'center', paddingHorizontal: 8 },
  edgeArrow: { color: theme.gold.base, fontSize: 18 },
  edgeText: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11 },
}));
