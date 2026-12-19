/**
 * Device telemetry history from the store's rollups (raw readings are kept one day; history lives in the 1-minute,
 * 15-minute and hourly rollups). One small chart per metric: the min–max band and the average line.
 */
import { useQuery } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { Pressable, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import EChart from '../../components/charts/EChart';
import type { EChartsOption } from '../../components/charts/echarts';
import { http } from '../../lib/api/client';

type Window = '24h' | '7d' | '30d';
interface History { device_id: string; window: Window; source: string; series: Record<string, Array<[string, number, number, number, number]>> }

const WINDOWS: Array<{ key: Window; label: string; bucket: string }> = [
  { key: '24h', label: 'Last 24 hours', bucket: '1-minute' },
  { key: '7d', label: 'Last 7 days', bucket: '15-minute' },
  { key: '30d', label: 'Last 30 days', bucket: 'hourly' },
];

function MetricChart({ name, pts }: { name: string; pts: History['series'][string] }) {
  const { theme } = useUnistyles();
  const option = useMemo<EChartsOption>(() => {
    const x = pts.map((p) => p[0]);
    return {
      animation: false,
      grid: { left: 52, right: 12, top: 10, bottom: 24 },
      tooltip: { trigger: 'axis', valueFormatter: (v: unknown) => (typeof v === 'number' ? v.toFixed(3) : String(v)) },
      xAxis: { type: 'time', axisLabel: { color: theme.colors.textDim, fontSize: 10 }, axisLine: { lineStyle: { color: theme.colors.rule } } },
      yAxis: { type: 'value', scale: true, axisLabel: { color: theme.colors.textDim, fontSize: 10 }, splitLine: { lineStyle: { color: theme.colors.rule } } },
      series: [
        { name: 'min', type: 'line', symbol: 'none', stack: 'band', lineStyle: { opacity: 0 }, data: pts.map((p, i) => [x[i], p[2]]) },
        { name: 'range', type: 'line', symbol: 'none', stack: 'band', lineStyle: { opacity: 0 }, areaStyle: { color: theme.gold.faint },
          data: pts.map((p, i) => [x[i], p[3] - p[2]]), tooltip: { show: false } },
        { name: 'average', type: 'line', symbol: 'none', lineStyle: { color: theme.gold.base, width: 1.5 }, data: pts.map((p, i) => [x[i], p[1]]) },
      ],
    } as EChartsOption;
  }, [pts, theme]);
  const last = pts[pts.length - 1];
  return (
    <View style={styles.metric}>
      <View style={styles.metricHead}>
        <Text style={styles.cell}>{name.replace(/_/g, ' ')}</Text>
        <Text style={styles.meta}>{last ? `latest average ${last[1].toLocaleString('en-IN', { maximumFractionDigits: 3 })} · ${pts.length} points` : ''}</Text>
      </View>
      <EChart option={option} height={130} label={`${name} history`} />
    </View>
  );
}

export function DeviceHistory({ deviceId }: { deviceId: string }) {
  const [w, setW] = useState<Window>('24h');
  const q = useQuery({
    queryKey: ['history', deviceId, w],
    queryFn: async () => (await http.get<History>(`/assets/devices/${encodeURIComponent(deviceId)}/history`, { params: { window: w } })).data,
    refetchInterval: w === '24h' ? 60_000 : 15 * 60_000,
  });
  const entries = Object.entries(q.data?.series ?? {});
  const win = WINDOWS.find((x) => x.key === w)!;
  return (
    <View style={{ gap: 10 }} testID="tab-history-body">
      <View style={styles.head}>
        <Text style={styles.h3}>Telemetry history</Text>
        <Text style={styles.dim}>{`${win.bucket} rollups kept by the store (raw readings are kept for one day). Gold line: average; band: minimum to maximum.`}</Text>
        <View style={styles.chips}>
          {WINDOWS.map((x) => (
            <Pressable key={x.key} onPress={() => setW(x.key)} style={[styles.chip, w === x.key && styles.chipOn]} accessibilityRole="button" aria-pressed={w === x.key}>
              <Text style={styles.chipText}>{x.label}</Text>
            </Pressable>
          ))}
        </View>
      </View>
      {q.isLoading ? <Text style={styles.dim}>Loading…</Text> : null}
      {q.isError ? <Text style={styles.dim}>History unavailable.</Text> : null}
      {q.data && !entries.length ? <Text style={styles.dim}>No rollups for this device in this window yet (the device may be inventory-only, or the store has not rolled up its readings).</Text> : null}
      <View style={styles.grid}>
        {entries.map(([k, pts]) => <MetricChart key={k} name={k} pts={pts} />)}
      </View>
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  head: { gap: 4, paddingBottom: 6, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  h3: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 16 },
  dim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  chips: { flexDirection: 'row', flexWrap: 'wrap', gap: 6, paddingTop: 4 },
  chip: { paddingHorizontal: 10, paddingVertical: 5, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 14 },
  chipOn: { borderColor: theme.gold.base, backgroundColor: theme.colors.well },
  chipText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  grid: { flexDirection: { xs: 'column', xl: 'row' }, flexWrap: 'wrap', gap: 16 },
  metric: { width: { xs: '100%', xl: '48%' }, gap: 4 },
  metricHead: { flexDirection: 'row', justifyContent: 'space-between', gap: 8 },
}));
