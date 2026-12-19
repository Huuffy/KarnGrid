/**
 * What isolating this device does, shown before anyone presses Isolate (incidents /isolation/impact).
 * Map: the device, its route to the control centre, every link, the devices that lose their path, standby substitutes
 * and the sites its substation feeds. Below: the same in words, and the cost per level (planning rates from config).
 */
import { useQuery } from '@tanstack/react-query';
import { useMemo } from 'react';
import { Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import GridMap from '../../components/map/GridMap';
import { linksApi, type Impact, type ImpactNode } from '../../lib/api/links';
import { TARGETS } from '../../stores/target';

const KIND_WORDS: Record<string, string> = {
  control: 'control link', network: 'network link', remote_access: 'vendor remote access', exposure: 'internet exposure',
  supply: 'power supply', electrical: 'power line',
};
const words = (s: string | null | undefined) => (s ?? '').replace(/_/g, ' ');
const inr = (n: number) => `₹${Math.round(n).toLocaleString('en-IN')}`;
const num = (n: number) => Math.round(n).toLocaleString('en-IN');
const nodeName = (n: ImpactNode) => (n.name ? `${n.name} (${words(n.type)})` : `${words(n.type)} ${n.id}`);

function bounds(pts: { lon: number | null; lat: number | null }[]): [number, number, number, number] | null {
  const xs = pts.filter((p) => p.lon != null && p.lat != null) as { lon: number; lat: number }[];
  if (!xs.length) return null;
  let [w, s, e, n] = [Infinity, Infinity, -Infinity, -Infinity];
  for (const p of xs) { w = Math.min(w, p.lon); e = Math.max(e, p.lon); s = Math.min(s, p.lat); n = Math.max(n, p.lat); }
  const pad = Math.max(0.05, (e - w) * 0.08, (n - s) * 0.08);
  return [w - pad, s - pad, e + pad, n + pad];
}

export function IsolationImpact({ id, level }: { id: string; level: string }) {
  const { theme, rt } = useUnistyles();
  const q = useQuery({ queryKey: ['isolation', 'impact', id], queryFn: () => linksApi.impact(id), staleTime: 60_000 });
  const layers = useQuery({ queryKey: ['assets', 'links', 'layers'], queryFn: linksApi.layers, staleTime: 30 * 60_000 });
  const hue = useMemo(() => {
    const m: Record<string, string> = {};
    for (const t of TARGETS) m[t.key] = t.hue;
    for (const l of layers.data?.layers ?? []) if (l.hue && !m[l.group]) m[l.group] = l.hue;
    return (t: string | null | undefined) => (t && m[t]) || theme.colors.textDim;
  }, [layers.data, theme.colors.textDim]);

  const map = useMemo(() => {
    const j = q.data;
    if (!j) return null;
    const d = j.device;
    const ok = (n: ImpactNode) => n.lon != null && n.lat != null;
    const seg = (a: ImpactNode, b: ImpactNode) => [a.lon!, a.lat!, b.lon!, b.lat!];
    const route: number[] = [];
    for (let i = 1; i < j.route.length; i++) if (ok(j.route[i - 1]) && ok(j.route[i])) route.push(...seg(j.route[i - 1], j.route[i]));
    const byTarget: Record<string, number[]> = {};
    for (const l of j.links) {
      if (!ok(l.other) || !ok(d)) continue;
      (byTarget[l.other.target ?? 'grid'] ??= []).push(...seg(d, l.other));
    }
    const siteNode = j.route[0];
    const site: Record<string, number[]> = {};
    for (const l of j.site.links) {
      const from = j.site.kind === 'essential_site' ? l.other : siteNode;
      const to = j.site.kind === 'essential_site' ? siteNode : l.other;
      if (!from || !to || !ok(from) || !ok(to)) continue;
      (site[l.other.target ?? 'grid'] ??= []).push(...seg(from, to));
    }
    const fed = j.site.links.filter((l) => l.kind === 'supply').map((l) => l.other).filter(ok);
    const lines = [
      ...Object.entries(byTarget).map(([t, c]) => ({ key: 'imp-link-' + t, color: hue(t), coords: c, width: 1.5, alpha: 200 })),
      ...Object.entries(site).map(([t, c]) => ({ key: 'imp-site-' + t, color: hue(t), coords: c, width: 1, alpha: 150 })),
      { key: 'imp-route', color: theme.gold.base, coords: route, width: 4, alpha: 255 },
    ];
    const pt = (n: { id: string; lon: number | null; lat: number | null }, label: string) => ({ device_id: n.id, label, lon: n.lon!, lat: n.lat! });
    const points = [
      { key: 'imp-affected', color: theme.rag.warn, radius: 2.5, data: j.downstream.sample.map((s) => pt(s, `Loses its path: ${words(s.type)}`)) },
      ...[...new Set(fed.map((s) => s.target ?? 'grid'))].map((t) => ({
        key: 'imp-fed-' + t, color: hue(t), radius: 3,
        data: fed.filter((s) => (s.target ?? 'grid') === t).map((s) => pt(s, `Fed by this substation: ${nodeName(s)}${s.backup_hours != null ? `, backup ${s.backup_hours} h` : ''}`)),
      })),
      { key: 'imp-route-pts', color: theme.gold.base, radius: 5, data: j.route.slice(1).filter(ok).map((n) => pt(n, `Route: ${nodeName(n)}`)) },
      { key: 'imp-subs', color: theme.rag.ok, radius: 7, ring: true, data: j.substitutes.map((s) => pt({ id: s.device_id, lon: s.lon, lat: s.lat }, `Substitute: ${words(s.class)} (${s.where})`)) },
      { key: 'imp-device', color: theme.rag.crit, radius: 7, data: ok(d) ? [pt(d, `This device: ${nodeName(d)}`)] : [] },
    ];
    const fit = bounds([d, ...j.route, ...j.links.map((l) => l.other).filter((o) => o.type !== 'internet'), ...j.substitutes,
      ...j.downstream.sample.slice(0, 120), ...fed.slice(0, 60)]);
    return { lines, points, fit };
  }, [q.data, hue, theme]);

  if (q.isPending) return <Text style={styles.meta}>Working out what isolating it affects…</Text>;
  if (q.isError || !q.data || !map) return <Text style={styles.meta}>Impact unavailable (incidents service).</Text>;
  const j = q.data;
  const L = j.levels[level];
  const linkCounts: Record<string, number> = {};
  for (const l of j.links) linkCounts[l.kind] = (linkCounts[l.kind] ?? 0) + 1;
  const vendor = j.links.filter((l) => l.kind === 'remote_access').length;
  const internet = j.links.some((l) => l.kind === 'exposure');
  const fedTotal = Object.values(j.site.fed_by_sector).reduce((a, b) => a + b, 0);

  return (
    <View style={styles.wrap} testID="isolation-impact">
      <Text style={styles.h4}>What isolating it affects</Text>
      <View style={styles.map}>
        <GridMap themeName={rt.themeName === 'light' ? 'light' : 'dark'} scope={{ level: 'national', code: 'IN' }} showSubstations={false}
          lines={map.lines} points={map.points} fitBounds={map.fit} testID="impact-map" />
      </View>
      <View style={styles.keyRow}>
        {[['This device', theme.rag.crit], ['Route to control centre', theme.gold.base], ['Loses its path', theme.rag.warn],
          ['Substitute', theme.rag.ok]].map(([k, c]) => (
          <View key={k} style={styles.keyItem}><View style={[styles.dot, { backgroundColor: c }]} /><Text style={styles.meta}>{k}</Text></View>
        ))}
        <Text style={styles.meta}>Thin lines: its links, coloured by service.</Text>
      </View>

      <Text style={styles.label}>Route</Text>
      <Text style={styles.body} testID="impact-route">
        {j.is_control_point
          ? `${nodeName(j.route[0] ?? j.device)} is itself a control point: everything below reports to it.`
          : j.route.length > 1 ? j.route.map(nodeName).join('  →  ') : 'No control route on record.'}
      </Text>

      <Text style={styles.label}>
        {j.links_total > j.links.length ? `Links (${num(j.links_total)}, ${num(j.links.length)} drawn)` : `Links (${num(j.links_total)})`}
      </Text>
      <Text style={styles.body}>
        {j.links.length ? Object.entries(linkCounts).map(([k, n]) => `${n} ${KIND_WORDS[k] ?? words(k)}${n === 1 ? '' : 's'}`).join(', ') + '.' : 'None on record.'}
        {vendor ? ` A vendor can reach it remotely (${vendor} path${vendor === 1 ? '' : 's'}): isolating cuts that path too.` : ''}
        {internet ? ' It is exposed to the internet.' : ''}
      </Text>

      <Text style={styles.label}>What stops</Text>
      <Text style={styles.body} testID="impact-downstream">
        {j.downstream.total
          ? `${num(j.downstream.total)}${j.downstream.capped ? '+' : ''} devices reach the control centre only through it: ${Object.entries(j.downstream.by_class).map(([c, n]) => `${num(n)} ${words(c)}`).join(', ')}.${j.downstream.consumers ? ` They serve ${num(j.downstream.consumers)} consumers.` : ''}`
          : 'No other device depends on it to reach the control centre.'}
        {` ${j.power}`}
      </Text>
      {j.site.kind === 'substation' ? (
        <Text style={styles.body}>
          {`Its substation feeds ${[j.site.feeders ? `${num(j.site.feeders)} feeders` : '', j.site.dts ? `${num(j.site.dts)} distribution transformers` : '', fedTotal ? `${num(fedTotal)} essential sites (${Object.entries(j.site.fed_by_sector).map(([s, n]) => `${num(n)} ${s}`).join(', ')})` : ''].filter(Boolean).join(', ') || 'other substations only'}. Power keeps flowing; what is lost is remote switching if a fault happens while it is isolated.`}
          {j.site.fed_lowest_backup.length ? ` Shortest backup: ${j.site.fed_lowest_backup.slice(0, 3).map((s) => `${s.name ?? `a ${words(s.type)}`} ${s.backup_hours} h`).join(', ')}.` : ''}
        </Text>
      ) : null}
      {j.site.kind === 'essential_site' && j.site.fed_by ? (
        <Text style={styles.body}>{`Its site is powered from ${nodeName(j.site.fed_by)}.`}</Text>
      ) : null}

      <Text style={styles.label}>Substitutes</Text>
      <Text style={styles.body} testID="impact-substitutes">
        {j.substitutes.length
          ? `${j.substitutes.length} can stand in: ${j.substitutes.map((s) => `${s.device_id} (${s.where}${s.km ? `, ${s.km} km` : ''})`).join(', ')}. Switch to ${j.substitutes[0].device_id} before isolating and the function carries on.`
          : j.substitute_rule === 'none' ? 'Nothing takes over for this kind of device: its function is lost or done by hand.' : j.substitute_rule === 'same_site' ? 'No second one at this site: its function is lost or done by hand.' : 'No healthy standby within reach: its function is lost or done by hand.'}
      </Text>

      <Text style={styles.label}>Cost of isolating, by level</Text>
      <View style={styles.table} testID="impact-cost">
        <View style={[styles.tr, styles.th]}>
          {['Level', 'Readings lost / h', 'Others cut off', 'Others lose control', 'Per hour', 'One-off'].map((h) => <Text key={h} style={[styles.td, styles.thText]}>{h}</Text>)}
        </View>
        {Object.entries(j.levels).map(([k, v]) => (
          <View key={k} style={[styles.tr, k === level && styles.trOn]}>
            <Text style={styles.td}>{`${k} ${v.name}`}</Text>
            <Text style={styles.td}>{num(v.readings_lost_per_hour)}</Text>
            <Text style={styles.td}>{num(v.devices_losing_path)}</Text>
            <Text style={styles.td}>{num(v.devices_losing_control)}</Text>
            <Text style={styles.td}>{inr(v.per_hour_inr)}</Text>
            <Text style={styles.td}>{inr(v.one_off_inr)}</Text>
          </View>
        ))}
      </View>
      {L ? (
        <Text style={styles.body}>
          {`At ${level}: `}
          {[...L.per_hour.map((x) => `${x.what} ${inr(x.inr)}/h`), ...L.one_off.map((x) => `${x.what} ${inr(x.inr)} once`)].join('; ') || 'no cost beyond the isolation itself'}.
          {j.crew && level === 'L4' ? ` Nearest crew ${j.crew.crew_id}, about ${j.crew.eta_min} min by road (${j.crew.road_km} km, estimated).` : ''}
        </Text>
      ) : null}
      {j.cost_so_far ? (
        <Text style={styles.warn} testID="impact-cost-so-far">
          {`Isolated now at ${j.cost_so_far.level} for ${j.cost_so_far.hours.toFixed(1)} h: about ${inr(j.cost_so_far.inr)} so far.`}
        </Text>
      ) : null}
      <Text style={styles.meta}>{j.cost_basis}</Text>
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  wrap: { gap: 6, paddingTop: 6, borderTopWidth: 1, borderTopColor: theme.colors.rule },
  h4: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 14 },
  map: { height: 320, borderRadius: theme.radius.tile, overflow: 'hidden', borderWidth: 1, borderColor: theme.colors.rule },
  keyRow: { flexDirection: 'row', flexWrap: 'wrap', gap: 12, alignItems: 'center' },
  keyItem: { flexDirection: 'row', alignItems: 'center', gap: 4 },
  dot: { width: 9, height: 9, borderRadius: 5 },
  label: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 11, textTransform: 'uppercase', letterSpacing: 0.6, marginTop: 4 },
  body: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  warn: { color: theme.rag.warn, fontFamily: theme.font.sansMedium, fontSize: 13 },
  table: { borderWidth: 1, borderColor: theme.colors.rule, borderRadius: theme.radius.tile },
  tr: { flexDirection: 'row', borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  trOn: { backgroundColor: theme.colors.panel },
  th: {},
  td: { flex: 1, paddingHorizontal: 6, paddingVertical: 5, color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 12, fontVariant: ['tabular-nums'] },
  thText: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium },
}));
