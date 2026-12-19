/**
 * Grid: the hierarchical command centre. One layout at every level of
 * NLDC → RLDC → SLDC → owner → org unit → site → device: breadcrumb, live RAG and counts, a map fitted to the node
 * (states filled by RAG at national / region level; children and red/amber devices as dots below that), the children
 * ranked worst first, and tabs scoped to the node. Every map dot, row and crumb drills; the URL holds the node and tab,
 * so Back walks up and any view can be shared.
 */
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { router, useLocalSearchParams } from 'expo-router';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Pressable, ScrollView, Text, TextInput, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import GridMap from '../../components/map/GridMap';
import type { GridMapProps } from '../../components/map/GridMap.types';
import { hierApi, LEVEL_LABEL, scopeRoot, type HierChild, type HierNode, type Rag } from '../../lib/api/hier';
import type { User } from '../../lib/api/types';
import { useRealtime, type RtMessage } from '../../lib/ws/realtime';
import { ragColor } from '../../theme/tokens';
import { NodeTabs, type TabKey } from './NodeTabs';

const n = (x: number | null | undefined) => (x == null ? '–' : x.toLocaleString('en-IN'));
const RAG_RANK: Record<string, number> = { red: 0, amber: 1, green: 2, grey: 3 };
const RAG_WORD: Record<Rag, string> = { red: 'Red', amber: 'Amber', green: 'Green', grey: 'Not evaluated' };
const SITE_TYPE: Record<string, string> = {
  substation: 'Substation', feeder: 'Feeder', dt: 'Distribution transformer', essential_site: 'Essential site',
  tower: 'Tower', control_centre: 'Control centre', smart_city: 'Smart city', discom: 'DISCOM head-end',
};
const OWNER_KIND: Record<string, string> = { discom: 'DISCOM', stu: 'State transmission utility', pgcil: 'Central transmission (POWERGRID)' };

const hexA = (hex: string, a: number) => {
  const v = parseInt(hex.slice(1), 16);
  return `rgba(${(v >> 16) & 255},${(v >> 8) & 255},${v & 255},${a.toFixed(2)})`;
};

type SortKey = 'worst' | 'red' | 'alerts' | 'devices' | 'name';

export function go(id: string, tab?: TabKey) {
  router.push({ pathname: '/grid', params: tab ? { n: id, tab } : { n: id } });
}

/** Live telemetry for the node from the realtime socket: msgs/s and devices reporting in the last tick. */
function useLive(node: HierNode | undefined) {
  const lvl = node?.node.level;
  const channels = !node ? [] : lvl === 'nldc' ? ['national', 'alerts', 'cyber'] : lvl === 'rldc' ? [`region:${node.region}`, 'alerts', 'cyber']
    : lvl === 'device' ? [`device:${node.node.id.slice(4)}`, `area:${node.area}`, 'alerts', 'cyber'] : [`area:${node.area}`, 'alerts', 'cyber'];
  const { messages, status } = useRealtime(channels, 400);
  const agg = useMemo(() => {
    const latest = new Map<string, RtMessage>();
    for (const m of messages) {
      if (!m.subject.startsWith('tel.agg.')) continue;
      const k = String(m.data.sldc_code ?? m.sldc_code);
      if (!latest.has(k)) latest.set(k, m);   // messages are newest first
    }
    const now = Date.now();
    let msgs = 0;
    let devices = 0;
    for (const m of latest.values()) {
      if (m.ts && now - Date.parse(m.ts) > 15_000) continue;
      msgs += Number(m.data.msgs ?? 0);
      devices += Number(m.data.devices ?? 0);
    }
    return { msgs, devices, areas: latest.size };
  }, [messages]);
  const alertSeq = messages.filter((m) => m.channel === 'alerts' || m.channel === 'cyber').length;
  const deviceMsgs = messages.filter((m) => m.channel.startsWith('device:'));
  return { status, agg, alertSeq, deviceMsgs };
}

function Breadcrumb({ crumbs }: { crumbs: HierNode['breadcrumb'] }) {
  return (
    <View style={styles.crumbs} role="navigation" accessibilityLabel="Breadcrumb">
      {crumbs.map((c, i) => {
        const last = i === crumbs.length - 1;
        return (
          <View key={c.id} style={styles.crumbItem}>
            {i ? <Text style={styles.crumbSep}>›</Text> : null}
            <Pressable onPress={() => !last && go(c.id)} disabled={last} accessibilityRole="link" testID={`crumb-${c.level}`}>
              <Text style={[styles.crumb, last && styles.crumbLast]} numberOfLines={1}>{c.name}</Text>
            </Pressable>
          </View>
        );
      })}
    </View>
  );
}

function Kpi({ label, value, tone, small }: { label: string; value: string; tone?: string; small?: boolean }) {
  return (
    <View style={styles.kpi}>
      <Text style={[small ? styles.kpiValueSm : styles.kpiValue, tone ? { color: tone } : null]}>{value}</Text>
      <Text style={styles.kpiLabel}>{label}</Text>
    </View>
  );
}

function Header({ d, live }: { d: HierNode; live: ReturnType<typeof useLive> }) {
  const { theme } = useUnistyles();
  const nd = d.node;
  const tone = ragColor(nd.rag);
  const meta = [LEVEL_LABEL[nd.level] ?? nd.level, nd.owner_kind ? OWNER_KIND[nd.owner_kind] : null,
    nd.site_type ? SITE_TYPE[nd.site_type] ?? nd.site_type : null, nd.town, nd.level === 'device' ? `${nd.class} · criticality ${nd.criticality}` : null]
    .filter(Boolean).join(' · ');
  const isDevice = nd.level === 'device';
  return (
    <View style={styles.header}>
      <Breadcrumb crumbs={d.breadcrumb} />
      <View style={styles.titleRow}>
        <View style={{ flexShrink: 1, gap: 2 }}>
          <Text style={styles.h1} role="heading" aria-level={1} numberOfLines={2}>{nd.name}</Text>
          <Text style={styles.dim}>{meta}</Text>
        </View>
        <View style={styles.ragBlock} accessibilityLabel={`Status ${RAG_WORD[nd.rag]}${nd.rag_reason ? ': ' + nd.rag_reason : ''}`} testID={`node-rag-${nd.rag}`}>
          <View style={[styles.ragDot, { backgroundColor: tone }]} />
          <View style={{ flexShrink: 1 }}>
            <Text style={[styles.ragWord, { color: tone }]}>{RAG_WORD[nd.rag]}</Text>
            <Text style={styles.meta} numberOfLines={2}>{nd.rag_reason ?? (d.rag_available ? '' : 'alerts service unavailable')}</Text>
          </View>
        </View>
      </View>
      <View style={styles.kpis}>
        {isDevice ? (
          <>
            <Kpi label="open alerts" value={n(nd.open_alerts)} tone={nd.open_alerts ? theme.rag.warn : undefined} />
            <Kpi label="telemetry" value={nd.live ? 'live' : 'inventory only'} small />
            <Kpi label="vendor and model" value={`${nd.vendor ?? '–'} ${nd.model ?? ''}`.trim()} small />
          </>
        ) : (
          <>
            <Kpi label="devices" value={n(nd.devices)} />
            <Kpi label="live devices" value={n(typeof nd.live === 'number' ? nd.live : undefined)} />
            <Kpi label="reporting" value={n(nd.reporting)} />
            <Kpi label="red" value={n(nd.red)} tone={nd.red ? theme.rag.crit : undefined} />
            <Kpi label="amber" value={n(nd.amber)} tone={nd.amber ? theme.rag.warn : undefined} />
            {nd.open_alerts != null ? <Kpi label="open alerts" value={n(nd.open_alerts)} /> : null}
          </>
        )}
        <View style={styles.liveBox} accessibilityLabel={`Realtime ${live.status}`} testID={`live-${live.status}`}>
          <View style={[styles.liveDot, { backgroundColor: live.status === 'open' ? theme.rag.ok : theme.rag.none }]} />
          <View>
            <Text style={styles.kpiValueSm}>{live.status !== 'open' ? 'polling' : live.agg.areas ? `${n(live.agg.msgs)} msg/s` : 'live'}</Text>
            <Text style={styles.kpiLabel}>{live.status !== 'open' ? 'realtime offline; refresh every 10 s' : live.agg.areas
              ? `${n(live.agg.devices)} devices reported in the last second` : 'waiting for the first telemetry tick'}</Text>
          </View>
        </View>
      </View>
    </View>
  );
}

/** Map fitted to the node. National / region: states filled by RAG (click a state to drill). Below: children and
 * the node's red / amber devices as dots (click to drill). */
function NodeMap({ d, scope }: { d: HierNode; scope: User['scope'] }) {
  const { rt, theme } = useUnistyles();
  const lvl = d.node.level;
  // each state in its own RAG colour, deeper the larger its share of red devices (a uniform red map says nothing)
  const stateFill = useMemo(() => {
    if (lvl !== 'nldc' && lvl !== 'rldc') return null;
    const o: Record<string, string> = {};
    for (const a of d.areas ?? []) {
      const share = a.reporting ? (a.red ?? 0) / a.reporting : 0;
      const alpha = a.rag === 'grey' ? 0.25 : a.rag === 'red' ? 0.3 + Math.min(0.6, share * 2.5) : 0.45;
      o[a.code] = hexA(ragColor(a.rag), alpha);
    }
    return o;
  }, [d, lvl]);
  const points = useMemo<NonNullable<GridMapProps['points']>>(() => {
    if (lvl === 'nldc' || lvl === 'rldc') return [];
    if (lvl === 'device') {
      return [{ key: 'self', color: theme.gold.base, ring: true, radius: 9,
        data: d.node.lon != null ? [{ device_id: d.node.id, label: d.node.name, lon: d.node.lon, lat: d.node.lat! }] : [] }];
    }
    const kids = d.children.filter((c) => c.lon != null);
    const byRag = (r: Rag) => kids.filter((c) => c.rag === r).map((c) => ({ device_id: c.id, label: `${c.name} · ${RAG_WORD[c.rag]}`, lon: c.lon!, lat: c.lat! }));
    const big = d.children_level !== 'site' && d.children_level !== 'device';
    const hot = (d.hot ?? []).filter((h) => d.children_level !== 'device');
    return [
      { key: 'kid-grey', color: theme.rag.none, data: byRag('grey'), radius: big ? 7 : 3.5 },
      { key: 'kid-green', color: theme.rag.ok, data: byRag('green'), radius: big ? 8 : 4 },
      { key: 'kid-amber', color: theme.rag.warn, data: byRag('amber'), radius: big ? 9 : 4.5 },
      { key: 'kid-red', color: theme.rag.crit, data: byRag('red'), radius: big ? 10 : 5 },
      ...(big ? [{ key: 'hot', color: theme.rag.crit, radius: 2.5,
        data: hot.map((h) => ({ device_id: 'DEV:' + h.device_id, label: `${h.name} (${h.class}) · ${RAG_WORD[h.rag]}, ${h.open_alerts} open`, lon: h.lon, lat: h.lat })) }] : []),
    ];
  }, [d, lvl, theme]);
  const mapScope = lvl === 'nldc' ? scope : lvl === 'rldc' ? { level: 'region' as const, code: d.node.code ?? '' } : { level: 'area' as const, code: d.area ?? '' };
  return (
    <View style={styles.mapWrap} testID="grid-node-map">
      <GridMap
        key={rt.themeName}
        themeName={rt.themeName === 'light' ? 'light' : 'dark'}
        scope={mapScope}
        showSubstations={false}
        stateFill={stateFill}
        onSelectState={(code) => go(`SLDC:${code}`)}
        points={points}
        onSelectPoint={(_k, item) => go(item.device_id)}
        fitBounds={lvl === 'nldc' || lvl === 'rldc' ? null : d.bbox ?? null}
        testID="grid-map"
      />
      <View style={styles.legend} pointerEvents="none">
        {(['red', 'amber', 'green', 'grey'] as Rag[]).map((r) => (
          <View key={r} style={styles.legendItem}>
            <View style={[styles.swatch, { backgroundColor: ragColor(r) }]} />
            <Text style={styles.legendText}>{RAG_WORD[r]}</Text>
          </View>
        ))}
        {d.hot_total ? <Text style={styles.legendText}>{`· small dots: ${n(d.hot_total)} red/amber devices`}</Text> : null}
      </View>
    </View>
  );
}

function childMeta(c: HierChild): string {
  if (c.level === 'device') return [c.class, c.vendor, c.live ? 'live' : 'inventory', `crit ${c.criticality}`].filter(Boolean).join(' · ');
  if (c.level === 'site') return SITE_TYPE[c.site_type ?? ''] ?? c.site_type ?? 'site';
  if (c.level === 'owner') return OWNER_KIND[c.owner_kind ?? ''] ?? 'Owner';
  return [LEVEL_LABEL[c.level], c.town].filter(Boolean).join(' · ');
}

function Children({ d }: { d: HierNode }) {
  const [sort, setSort] = useState<SortKey>('worst');
  const [q, setQ] = useState('');
  const [shown, setShown] = useState(60);
  useEffect(() => { setShown(60); setQ(''); }, [d.node.id]);
  const rows = useMemo(() => {
    const f = q.trim().toLowerCase();
    const xs = d.children.filter((c) => !f || c.name.toLowerCase().includes(f) || c.id.toLowerCase().includes(f));
    const cmp: Record<SortKey, (a: HierChild, b: HierChild) => number> = {
      worst: (a, b) => RAG_RANK[a.rag] - RAG_RANK[b.rag] || (b.red ?? 0) - (a.red ?? 0) || (b.open_alerts ?? 0) - (a.open_alerts ?? 0),
      red: (a, b) => (b.red ?? 0) - (a.red ?? 0),
      alerts: (a, b) => (b.open_alerts ?? 0) - (a.open_alerts ?? 0),
      devices: (a, b) => b.devices - a.devices,
      name: (a, b) => a.name.localeCompare(b.name),
    };
    return [...xs].sort(cmp[sort]);
  }, [d.children, sort, q]);
  if (!d.children.length) return null;
  const label = LEVEL_LABEL[d.children_level ?? ''] ?? 'Children';
  const isDev = d.children_level === 'device';
  return (
    <View style={styles.block} testID="grid-children">
      <View style={styles.blockHead}>
        <Text style={styles.h2}>{`${d.children.length.toLocaleString('en-IN')} ${label.toLowerCase()}${d.children.length === 1 ? '' : label.endsWith('s') ? '' : 's'}`}</Text>
        <View style={styles.sortRow}>
          {(['worst', 'red', 'alerts', 'devices', 'name'] as SortKey[]).filter((k) => !(isDev && (k === 'red' || k === 'devices'))).map((k) => (
            <Pressable key={k} onPress={() => setSort(k)} style={[styles.sortChip, sort === k && styles.sortOn]} accessibilityRole="button" aria-pressed={sort === k}>
              <Text style={styles.sortText}>{{ worst: 'Worst first', red: 'Most red', alerts: 'Most alerts', devices: 'Most devices', name: 'Name' }[k]}</Text>
            </Pressable>
          ))}
        </View>
      </View>
      {d.children.length > 12 ? (
        <TextInput value={q} onChangeText={setQ} placeholder={`Find a ${label.toLowerCase()} by name or id`} style={styles.search}
          placeholderTextColor="#8A8478" accessibilityLabel="Filter" testID="grid-filter" />
      ) : null}
      <View style={styles.thead}>
        <Text style={[styles.th, { flex: 1 }]}>{label}</Text>
        {isDev ? null : <Text style={styles.thN}>devices</Text>}
        {isDev ? null : <Text style={styles.thN}>reporting</Text>}
        {isDev ? null : <Text style={styles.thN}>red</Text>}
        {isDev ? null : <Text style={styles.thN}>amber</Text>}
        <Text style={styles.thN}>open alerts</Text>
      </View>
      {rows.slice(0, shown).map((c) => (
        <Pressable key={c.id} onPress={() => go(c.id)} style={styles.row} accessibilityRole="link" testID={`child-${c.level}`}>
          <View style={[styles.rowRag, { backgroundColor: ragColor(c.rag) }]} accessibilityLabel={RAG_WORD[c.rag]} />
          <View style={{ flex: 1, gap: 1, minWidth: 0 }}>
            <Text style={styles.cell} numberOfLines={1}>{c.name}</Text>
            <Text style={styles.meta} numberOfLines={1}>{childMeta(c)}{c.rag_reason ? ` · ${c.rag_reason}` : ''}</Text>
          </View>
          {isDev ? null : <Text style={styles.num}>{n(c.devices)}</Text>}
          {isDev ? null : <Text style={styles.num}>{n(c.reporting)}</Text>}
          {isDev ? null : <Text style={[styles.num, c.red ? styles.red : null]}>{n(c.red)}</Text>}
          {isDev ? null : <Text style={[styles.num, c.amber ? styles.amber : null]}>{n(c.amber)}</Text>}
          <Text style={styles.num}>{n(c.open_alerts)}</Text>
        </Pressable>
      ))}
      {rows.length > shown ? (
        <Pressable onPress={() => setShown((s) => s + 120)} style={styles.more} accessibilityRole="button">
          <Text style={styles.moreText}>{`Show more (${(rows.length - shown).toLocaleString('en-IN')} left)`}</Text>
        </Pressable>
      ) : null}
    </View>
  );
}

export function GridScreen({ user }: { user: User }) {
  const params = useLocalSearchParams<{ n?: string; tab?: string }>();
  const root = scopeRoot(user.scope);
  const nodeId = typeof params.n === 'string' && params.n ? params.n : root;
  const tab = (typeof params.tab === 'string' ? params.tab : undefined) as TabKey | undefined;
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ['hier', nodeId],
    queryFn: () => hierApi.node(nodeId),
    refetchInterval: 10_000,
    placeholderData: (prev) => (prev && prev.node.id === nodeId ? prev : undefined),
    retry: (count, err: unknown) => (err as { response?: { status?: number } })?.response?.status !== 404 && count < 2,
  });
  const live = useLive(q.data);
  // a new alert or cyber detection: refresh the node's RAG within a second (server caches 5 s, so this stays cheap)
  const lastSeq = useRef(0);
  useEffect(() => {
    if (live.alertSeq === lastSeq.current) return;
    lastSeq.current = live.alertSeq;
    const t = setTimeout(() => void qc.invalidateQueries({ queryKey: ['hier', nodeId] }), 1000);
    return () => clearTimeout(t);
  }, [live.alertSeq, nodeId, qc]);

  if (q.isError && !q.data) {
    const status = (q.error as { response?: { status?: number } })?.response?.status;
    return (
      <View style={styles.screen}>
        <View style={styles.content}>
          <Text style={styles.h1}>Not found</Text>
          <Text style={styles.dim}>{status === 404 ? 'This node does not exist or is outside your scope.' : 'The hierarchy could not be loaded.'}</Text>
          <Pressable onPress={() => go(root)} style={styles.more} accessibilityRole="link"><Text style={styles.moreText}>Back to your scope</Text></Pressable>
        </View>
      </View>
    );
  }
  const d = q.data;
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="grid-screen">
      {!d ? (
        <View style={[styles.skeleton, { height: 420 }]} accessibilityLabel="loading" />
      ) : (
        <>
          <Header d={d} live={live} />
          <View style={styles.split}>
            <View style={styles.mapCol}><NodeMap d={d} scope={user.scope} /></View>
            <View style={styles.sideCol}>
              {d.node.level === 'device' ? <DeviceLive msgs={live.deviceMsgs} /> : <Children d={d} />}
            </View>
          </View>
          <NodeTabs d={d} user={user} tab={tab} liveSeq={live.alertSeq} deviceMsgs={live.deviceMsgs} />
        </>
      )}
    </ScrollView>
  );
}

/** Device level, right of the map: the latest live metrics from the device's socket channel, each with a sparkline. */
function DeviceLive({ msgs }: { msgs: RtMessage[] }) {
  const { theme } = useUnistyles();
  const series = useMemo(() => {
    const s: Record<string, number[]> = {};
    for (const m of [...msgs].reverse()) {
      const met = (m.data.metrics ?? {}) as Record<string, number>;
      for (const [k, v] of Object.entries(met)) if (typeof v === 'number') (s[k] ??= []).push(v);
    }
    return Object.entries(s).slice(0, 12);
  }, [msgs]);
  const last = msgs[0];
  return (
    <View style={styles.block} testID="device-live">
      <View style={styles.blockHead}>
        <Text style={styles.h2}>Live telemetry</Text>
        <Text style={styles.dim}>{last ? `last update ${new Date(String(last.data.ts ?? last.ts)).toLocaleTimeString('en-IN')} (signed, via ingest)` : 'Waiting for the next reading from this device…'}</Text>
      </View>
      {series.map(([k, v]) => {
        const lo = Math.min(...v);
        const hi = Math.max(...v);
        const span = hi - lo || 1;
        return (
          <View key={k} style={styles.metricRow}>
            <Text style={[styles.cell, { width: 150 }]} numberOfLines={1}>{k.replace(/_/g, ' ')}</Text>
            <View style={styles.spark}>
              {v.slice(-40).map((x, i) => (
                <View key={i} style={{ flex: 1, height: `${12 + ((x - lo) / span) * 88}%`, backgroundColor: theme.gold.deep, marginHorizontal: 0.5 }} />
              ))}
            </View>
            <Text style={styles.num}>{Number(v[v.length - 1]).toLocaleString('en-IN', { maximumFractionDigits: 3 })}</Text>
          </View>
        );
      })}
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 16, xl: 28 }, paddingVertical: { xs: 16, xl: 24 }, gap: { xs: 20, xl: 24 } },
  skeleton: { backgroundColor: theme.colors.well, borderRadius: theme.radius.tile },
  header: { gap: 12 },
  crumbs: { flexDirection: 'row', flexWrap: 'wrap', alignItems: 'center', gap: 4 },
  crumbItem: { flexDirection: 'row', alignItems: 'center', gap: 4 },
  crumb: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 13, maxWidth: 260 },
  crumbLast: { color: theme.colors.textDim },
  crumbSep: { color: theme.colors.textDim, fontSize: 13 },
  titleRow: { flexDirection: { xs: 'column', xl: 'row' }, justifyContent: 'space-between', alignItems: { xs: 'flex-start', xl: 'flex-end' }, gap: 12 },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 26, xl: 36 }, letterSpacing: -0.4 },
  h2: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 17 },
  dim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  ragBlock: { flexDirection: 'row', alignItems: 'center', gap: 10, maxWidth: 420 },
  ragDot: { width: 14, height: 14, borderRadius: 7 },
  ragWord: { fontFamily: theme.font.sansSemi, fontSize: 22 },
  kpis: { flexDirection: 'row', flexWrap: 'wrap', gap: { xs: 18, xl: 32 }, paddingVertical: 12, borderTopWidth: 1, borderBottomWidth: 1, borderColor: theme.colors.rule },
  kpi: { gap: 2, minWidth: 80 },
  kpiValue: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 20, xl: 26 }, fontVariant: ['tabular-nums'] },
  kpiValueSm: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 16, fontVariant: ['tabular-nums'] },
  kpiLabel: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  liveBox: { flexDirection: 'row', alignItems: 'center', gap: 8, marginLeft: { xs: 0, xl: 'auto' } },
  liveDot: { width: 10, height: 10, borderRadius: 5 },
  split: { flexDirection: { xs: 'column', xl: 'row' }, gap: 24, alignItems: 'stretch' },
  mapCol: { flex: 3, minWidth: 0 },
  sideCol: { flex: 2, minWidth: 0 },
  mapWrap: { height: { xs: 340, xl: 560 }, borderWidth: 1, borderColor: theme.colors.rule, overflow: 'hidden' },
  legend: { position: 'absolute', left: 10, bottom: 10, flexDirection: 'row', flexWrap: 'wrap', gap: 10, backgroundColor: theme.colors.panel, paddingHorizontal: 8, paddingVertical: 5, opacity: 0.92 },
  legendItem: { flexDirection: 'row', alignItems: 'center', gap: 5 },
  swatch: { width: 9, height: 9, borderRadius: 5 },
  legendText: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11 },
  block: { gap: 6 },
  blockHead: { gap: 6, paddingBottom: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  sortRow: { flexDirection: 'row', flexWrap: 'wrap', gap: 6 },
  sortChip: { paddingHorizontal: 9, paddingVertical: 4, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 12 },
  sortOn: { borderColor: theme.gold.base, backgroundColor: theme.colors.well },
  sortText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  search: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13, borderWidth: 1, borderColor: theme.colors.rule, paddingHorizontal: 10, paddingVertical: 7, backgroundColor: theme.colors.panel },
  thead: { flexDirection: 'row', alignItems: 'center', gap: 8, paddingLeft: 14, paddingTop: 4 },
  th: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 11 },
  thN: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 11, width: 58, textAlign: 'right' },
  row: { flexDirection: 'row', alignItems: 'center', gap: 8, paddingVertical: 7, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  rowRag: { width: 6, alignSelf: 'stretch', borderRadius: 1 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14, flexShrink: 1 },
  num: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13, fontVariant: ['tabular-nums'], width: 58, textAlign: 'right' },
  red: { color: theme.rag.crit },
  amber: { color: theme.rag.warn },
  more: { paddingVertical: 10 },
  moreText: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  metricRow: { flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 6, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  spark: { flex: 1, height: 26, flexDirection: 'row', alignItems: 'flex-end' },
}));
