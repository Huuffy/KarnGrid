import { useQueries, useQuery } from '@tanstack/react-query';
import { useCallback, useMemo, useState } from 'react';
import { Pressable, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import GridMap from '../../components/map/GridMap';
import { Panel } from '../../components/ui/Panel';
import { useT } from '../../i18n';
import type { ScopeLevel, SubstationProps } from '../../lib/api/types';
import { useSubstations } from './queries';
import type { GridMapProps } from '../../components/map/GridMap.types';
import { http } from '../../lib/api/client';
import { linksApi, type LinkLayer } from '../../lib/api/links';
import { TARGETS, useTarget } from '../../stores/target';

const SITE_TARGETS = ['its', 'water', 'muni'] as const;

const BANDS = ['765kV+', '400kV', '220kV'] as const;
const DOT: Record<string, number> = { '765kV+': 8, '400kV': 6, '220kV': 4 };

/** India (SoI outline) by RLDC region, with the real ≥220 kV substations in scope. */
export function MapPanel({ scope, activity, title }: { scope: { level: ScopeLevel; code: string }; activity?: GridMapProps['activity']; title?: string }) {
  const t = useT();
  const { rt } = useUnistyles();
  const q = useSubstations();
  const [selected, setSelected] = useState<SubstationProps | null>(null);
  const [basemap, setBasemap] = useState<'tiles' | 'offline'>('tiles');
  const onSelect = useCallback((s: SubstationProps | null) => setSelected(s), []);
  const target = useTarget((s) => s.target);
  const wanted = SITE_TARGETS.filter((d) => target === 'all' || target === d);
  const siteQs = useQueries({
    queries: SITE_TARGETS.map((d) => ({
      queryKey: ['assets', 'domain-sites', d],
      queryFn: async () => (await http.get('/assets/domain-sites', { params: { domain: d, limit: 20000 } })).data,
      staleTime: 30 * 60_000,
      enabled: wanted.includes(d),
    })),
  });
  const domainSites = useMemo(
    () =>
      SITE_TARGETS.map((d, i) => ({ d, data: siteQs[i].data as { features: never[] } | undefined }))
        .filter((x) => wanted.includes(x.d) && x.data)
        .map((x) => ({ domain: x.d, color: TARGETS.find((t) => t.key === x.d)!.hue, features: x.data!.features })),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [siteQs.map((q) => q.dataUpdatedAt).join(','), target],
  );
  const siteCount = domainSites.reduce((s, g) => s + g.features.length, 0);

  // Connection links: real fleet topology edges, one layer per kind x target; only switched-on layers are fetched.
  const layersQ = useQuery({ queryKey: ['assets', 'links', 'layers'], queryFn: linksApi.layers, staleTime: 30 * 60_000 });
  const [linkOn, setLinkOn] = useState<Record<string, boolean>>({});
  const shownLayers = useMemo(
    () => (layersQ.data?.layers ?? []).filter((l) => l.segments > 0 && (target === 'all' || l.group === target || (l.kind === 'grid_lines' && (target === 'grid' || target === 'ami')))),
    [layersQ.data, target],
  );
  const isOn = (l: LinkLayer) => linkOn[l.key] ?? l.default_on;
  const onLayers = shownLayers.filter(isOn);
  const lineQs = useQueries({
    queries: onLayers.map((l) => ({ queryKey: ['assets', 'links', l.key], queryFn: () => linksApi.layer(l.key), staleTime: 30 * 60_000 })),
  });
  const lines = useMemo(
    () => lineQs.filter((x) => x.data).map((x) => ({
      key: x.data!.key, color: x.data!.hue ?? '#B8B2A4', coords: x.data!.coords,
      // live attacks / failures on the map: the wiring fades behind them
      alpha: (activity?.length ? 0.5 : 1) * (x.data!.kind === 'grid_lines' ? 70 : x.data!.segments > 20000 ? 45 : 90),
    })),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [lineQs.map((x) => x.dataUpdatedAt).join(','), (activity?.length ?? 0) > 0],
  );
  // the points where each layer's lines meet (control centres, feeding substations), named, sized by how many report there
  const HUB_WORD: Record<string, string> = { iccc_server: 'City command centre (ICCC)', ems_scada: 'Grid control centre (SCADA)',
    ami_hes: 'Smart-meter head-end server', substation: 'Feeding substation' };
  const hubPoints = useMemo(() => lineQs.filter((x) => x.data?.hubs?.length).map((x) => ({
    key: 'hubs-' + x.data!.key, color: x.data!.hue ?? '#B8B2A4', ring: true,
    radius: x.data!.kind === 'grid_lines' ? 4 : 8,
    data: x.data!.hubs!.slice(0, 400).map((h) => ({
      device_id: h.id, lon: h.lon, lat: h.lat,
      label: `${HUB_WORD[h.class] ?? h.class.replace(/_/g, ' ')}: ${h.name} (${h.links.toLocaleString('en-IN')} ${h.class === 'substation' ? 'sites fed from here' : 'devices report here'})`,
    })),
  })),
  // eslint-disable-next-line react-hooks/exhaustive-deps
  [lineQs.map((x) => x.dataUpdatedAt).join(',')]);
  const [explain, setExplain] = useState<string | null>(null);

  const byBand = useMemo(() => {
    const m: Record<string, number> = {};
    for (const f of q.data?.features ?? []) {
      const b = f.properties.voltage_band ?? 'other';
      m[b] = (m[b] ?? 0) + 1;
    }
    return m;
  }, [q.data]);
  const total = q.data?.features.length ?? 0;
  const showSubs = target === 'all' || target === 'grid' || target === 'ami';

  return (
    <Panel
      title={title ?? t('wall.map')}
      provenance={q.data?.provenance ?? 'historical'}
      provenanceDetail={`${showSubs ? total.toLocaleString('en-IN') + ' substations' : ''}${showSubs && siteCount ? ' + ' : ''}${siteCount ? siteCount.toLocaleString('en-IN') + ' ITS/water/municipal sites (OSM)' : ''}`}
      testID="panel-map"
      style={styles.panel}
    >
      <View style={styles.mapWrap}>
        <GridMap
          key={rt.themeName}
          themeName={rt.themeName === 'light' ? 'light' : 'dark'}
          substations={q.data}
          domainSites={domainSites}
          activity={activity}
          showSubstations={showSubs}
          lines={lines}
          points={hubPoints}
          scope={scope}
          onSelectSubstation={onSelect}
          onBasemapStatus={setBasemap}
          testID="grid-map"
        />
        <View style={styles.legend} pointerEvents="box-none">
          <View style={styles.legendRow}>
            {TARGETS.filter((x) => x.key !== 'all' && (target === 'all' || target === x.key)).map((x) => (
              <View key={x.key} style={styles.legendItem}>
                <View style={[styles.swatch, { backgroundColor: x.hue, borderRadius: 5 }]} />
                <Text style={styles.legendText}>{x.short}</Text>
              </View>
            ))}
          </View>
          {activity?.length ? (
            <View style={styles.legendRow}>
              <View style={styles.legendItem}><View style={[styles.swatch, { backgroundColor: '#E5484D', borderRadius: 5 }]} /><Text style={styles.legendText}>Attack</Text></View>
              <View style={styles.legendItem}><View style={[styles.swatch, { backgroundColor: '#F28C28', borderRadius: 5 }]} /><Text style={styles.legendText}>Failure</Text></View>
            </View>
          ) : (
            <View style={styles.legendRow}>
              {BANDS.map((b) => (
                <View key={b} style={styles.legendItem}>
                  <View style={[styles.dot, { width: DOT[b], height: DOT[b], borderRadius: DOT[b] / 2 }]} />
                  <Text style={styles.legendText}>{`${b} ${(byBand[b] ?? 0).toLocaleString('en-IN')}`}</Text>
                </View>
              ))}
            </View>
          )}
          {basemap === 'offline' ? <Text style={styles.offline}>{t('wall.offlineMap')}</Text> : null}
        </View>
        {selected ? (
          <View style={styles.card} testID="substation-card">
            <View style={styles.cardHead}>
              <Text style={styles.cardTitle} numberOfLines={2}>
                {(selected as { display_name?: string | null }).display_name ?? selected.name ?? 'Substation'}
              </Text>
              <Pressable onPress={() => setSelected(null)} accessibilityRole="button" accessibilityLabel="Close" style={styles.close}>
                <Text style={styles.closeText}>×</Text>
              </Pressable>
            </View>
            <Text style={styles.cardMeta}>
              {selected.voltage_kv ? `${Math.round(selected.voltage_kv)} kV (${selected.voltage_band})` : selected.voltage_band}
            </Text>
            <Text style={styles.cardMeta}>{[selected.owner, selected.sldc_code, selected.region].filter(Boolean).join(' / ')}</Text>
            <Text style={styles.cardId} selectable>
              {selected.id}
            </Text>
          </View>
        ) : null}
      </View>
      <View style={styles.links} testID="map-links">
        <Text style={styles.linksHead}>
          {layersQ.isError ? 'Connections unavailable (assets service)' : layersQ.isPending ? 'Loading connections…' : 'Connections (real fleet topology; tap to show or hide)'}
        </Text>
        <View style={styles.legendRow}>
          {shownLayers.map((l) => {
            const on = isOn(l);
            return (
              <Pressable key={l.key} testID={`link-${l.key}`} accessibilityRole="switch" aria-checked={on} accessibilityHint={l.explain}
                onPress={() => { setLinkOn((s) => ({ ...s, [l.key]: !on })); setExplain(`${l.label}: ${l.explain}`); }}
                style={[styles.linkChip, on && styles.linkChipOn]}>
                <View style={[styles.lineSwatch, { backgroundColor: l.hue ?? '#B8B2A4', opacity: on ? 1 : 0.35 }]} />
                <Text style={[styles.legendText, on && styles.linkTextOn]}>{`${l.label} ${l.edges.toLocaleString('en-IN')}`}</Text>
              </Pressable>
            );
          })}
        </View>
        {explain ? <Text style={styles.legendText}>{explain}</Text> : null}
      </View>
    </Panel>
  );
}

const styles = StyleSheet.create((theme) => ({
  panel: {},
  mapWrap: {
    height: { xs: 380, md: 520, xl: 600, xxl: 760 },
    marginHorizontal: 0,
    position: 'relative',
    borderTopWidth: 1,
    borderTopColor: theme.colors.rule,
  },
  legend: {
    position: 'absolute',
    left: 10,
    bottom: 10,
    gap: 6,
    padding: 8,
    borderRadius: theme.radius.tile,
    backgroundColor: theme.colors.panel,
    borderWidth: 1,
    borderColor: theme.colors.rule,
    maxWidth: 360,
  },
  legendRow: { flexDirection: 'row', flexWrap: 'wrap', gap: 10, alignItems: 'center' },
  legendItem: { flexDirection: 'row', alignItems: 'center', gap: 4 },
  swatch: { width: 10, height: 10, borderRadius: 2 },
  dot: { backgroundColor: theme.rag.none, borderWidth: 0.5, borderColor: theme.colors.ink },
  legendText: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11, fontVariant: ['tabular-nums'] },
  offline: { color: theme.rag.warn, fontFamily: theme.font.sansMedium, fontSize: 11 },
  card: {
    position: 'absolute',
    top: 10,
    left: 10,
    width: 260,
    padding: 10,
    gap: 2,
    borderRadius: theme.radius.tile,
    backgroundColor: theme.colors.panel,
    borderWidth: 1,
    borderColor: theme.colors.rule,
  },
  cardHead: { flexDirection: 'row', justifyContent: 'space-between', gap: 8 },
  cardTitle: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 14, flex: 1 },
  close: { minWidth: 28, minHeight: 28, alignItems: 'center', justifyContent: 'center' },
  closeText: { color: theme.colors.textDim, fontSize: 18 },
  cardMeta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  links: { padding: 10, gap: 6, borderTopWidth: 1, borderTopColor: theme.colors.rule },
  linksHead: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  linkChip: { flexDirection: 'row', alignItems: 'center', gap: 6, paddingHorizontal: 8, paddingVertical: 5, minHeight: 28, borderRadius: theme.radius.tile, borderWidth: 1, borderColor: theme.colors.rule },
  linkChipOn: { borderColor: theme.colors.textDim },
  linkTextOn: { color: theme.colors.text },
  lineSwatch: { width: 16, height: 3, borderRadius: 2 },
  cardId: { color: theme.colors.textDim, fontFamily: theme.font.mono, fontSize: 11, marginTop: 4 },
}));
