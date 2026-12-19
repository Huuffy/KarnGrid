import { useEffect, useMemo, useState } from 'react';
import { Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import EChart from '../../components/charts/EChart';
import type { EChartsOption } from '../../components/charts/echarts';
import { Panel } from '../../components/ui/Panel';
import {
  FREQ_CRIT,
  IEGC_BAND,
  PULSE_TICK_MS,
  STALE_AFTER_TICKS,
  freqStatus,
} from '../../config/thresholds';
import { useT } from '../../i18n';
import { ragColor } from '../../theme/tokens';
import { lastPoint, pctInBand } from './frequency';
import { usePulse } from './queries';

function useNow(intervalMs: number) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(id);
  }, [intervalMs]);
  return now;
}

function fmtAge(ms: number): string {
  const s = Math.round(ms / 1000);
  if (s < 120) return `${s} s`;
  const m = Math.round(s / 60);
  return m < 120 ? `${m} min` : `${Math.round(m / 60)} h`;
}

/** National pulse: the replayed NLDC 10 s frequency trace against the lit IEGC corridor. */
export function PulsePanel() {
  const t = useT();
  const { theme } = useUnistyles();
  const q = usePulse();
  const now = useNow(PULSE_TICK_MS / 2);
  const band = q.data?.band ?? IEGC_BAND;
  const last = lastPoint(q.data);
  const status = last ? freqStatus(last.hz, band) : 'grey';
  const ageMs = last ? now - last.at.getTime() : 0;
  const stale = !!last && ageMs > PULSE_TICK_MS * STALE_AFTER_TICKS;
  const inBand = q.data ? pctInBand(q.data.points, band) : null;

  const option = useMemo<EChartsOption>(() => {
    const pts = q.data?.points ?? [];
    const values = pts.map(([, hz]) => hz);
    const lo = Math.min(FREQ_CRIT[0], ...values);
    const hi = Math.max(FREQ_CRIT[1], ...values);
    return {
      animation: false,
      grid: { left: 44, right: 12, top: 8, bottom: 22 },
      xAxis: {
        type: 'time',
        axisLine: { lineStyle: { color: theme.colors.rule } },
        axisLabel: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11, hideOverlap: true },
        splitLine: { show: false },
      },
      yAxis: {
        type: 'value',
        min: Math.floor(lo * 20) / 20,
        max: Math.ceil(hi * 20) / 20,
        interval: 0.1,
        axisLabel: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11, formatter: (v: number) => v.toFixed(1) },
        splitLine: { lineStyle: { color: theme.colors.rule, opacity: 0.6 } },
      },
      tooltip: {
        trigger: 'axis',
        backgroundColor: theme.colors.panel,
        borderColor: theme.colors.rule,
        textStyle: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 12 },
        valueFormatter: (v: unknown) => `${Number(v).toFixed(3)} Hz`,
      },
      series: [
        {
          type: 'line',
          name: 'Hz',
          // epoch ms: ECharts mis-parses ISO strings with a +05:30 minute offset
          data: pts.map(([iso, hz]) => [Date.parse(iso), hz]),
          showSymbol: false,
          // replayed provenance is drawn dashed 4/2
          lineStyle: { color: theme.colors.text, width: 1.5, type: [4, 2] },
          markArea: {
            silent: true,
            itemStyle: { color: ragColor('green'), opacity: 0.12 },
            data: [[{ yAxis: band[0] }, { yAxis: band[1] }]],
          },
          markLine: {
            silent: true,
            symbol: 'none',
            label: { show: false },
            lineStyle: { color: ragColor('green'), opacity: 0.55, type: 'solid', width: 1 },
            data: [{ yAxis: band[0] }, { yAxis: band[1] }],
          },
        },
      ],
    };
  }, [q.data, band, theme]);

  const edge = status === 'grey' ? theme.colors.rule : ragColor(status);

  return (
    <Panel
      title={t('wall.pulse')}
      provenance={q.data?.provenance ?? 'replayed'}
      provenanceDetail={q.data?.source_day ? `NLDC ${q.data.source_day}` : undefined}
      loading={q.isPending}
      error={q.isError && !q.data}
      skeletonHeight={150}
      testID="panel-pulse"
      style={{ borderLeftWidth: 4, borderLeftColor: edge }}
    >
      <View style={styles.body}>
        <View style={styles.readout}>
          <Text style={[styles.hz, stale && styles.dim]} testID="pulse-hz">
            {last ? last.hz.toFixed(3) : '–'}
            <Text style={styles.unit}> Hz</Text>
          </Text>
          <Text style={styles.meta}>{t('wall.band', { lo: band[0].toFixed(2), hi: band[1].toFixed(2) })}</Text>
          <Text style={styles.meta}>
            <Text style={[styles.metaStrong, { color: theme.colors.text }]}>
              {inBand == null ? '–' : `${inBand.toFixed(1)}%`}
            </Text>
            {`  ${t('wall.inBandWindow')}`}
          </Text>
          <Text style={[styles.meta, { color: edge }]}>
            {t(`rag.${status}`)}
            {stale ? `  ${t('wall.stale', { age: fmtAge(ageMs) })}` : ''}
          </Text>
        </View>
        <View style={styles.chart}>
          <EChart option={option} height={150} label="National frequency, last hour, against the IEGC band" testID="pulse-chart" />
        </View>
      </View>
    </Panel>
  );
}

const styles = StyleSheet.create((theme) => ({
  body: {
    flexDirection: { xs: 'column', md: 'row' },
    gap: 12,
    paddingHorizontal: 14,
    paddingBottom: 10,
  },
  readout: { minWidth: 210, gap: 2 },
  chart: { flex: 1, minWidth: 0 },
  hz: {
    color: theme.colors.text,
    fontFamily: theme.font.sansSemi,
    fontSize: { xs: theme.type.kpi.xs, xl: theme.type.kpi.xl, xxl: theme.type.kpi.xxl },
    fontVariant: ['tabular-nums'],
  },
  unit: { fontSize: 18, color: theme.colors.textDim, fontFamily: theme.font.sans },
  dim: { color: theme.colors.textDim },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, fontVariant: ['tabular-nums'] },
  metaStrong: { fontFamily: theme.font.sansSemi },
}));
