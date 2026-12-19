import { useMemo } from 'react';
import { Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import EChart from '../../components/charts/EChart';
import type { EChartsOption } from '../../components/charts/echarts';
import { Panel } from '../../components/ui/Panel';
import { MEMORY_DAYS_PHONE } from '../../config/thresholds';
import { useT } from '../../i18n';
import type { FrequencyDailyRow } from '../../lib/api/types';
import { memory } from '../../theme/tokens';
import { calendarCells, yearlyInBand } from './frequency';
import { useDaily } from './queries';

const DOW = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function fmtDate(iso: string): string {
  const [y, m, d] = iso.split('-');
  return `${Number(d)} ${MONTHS[Number(m) - 1]} ${y}`;
}

function rowTooltip(date: string, r: FrequencyDailyRow | null, extra: Record<string, unknown> | undefined): string {
  if (!r || r.pct_in_band == null) {
    return `<b>${fmtDate(date)}</b><br/>No NLDC figure for this day: not published at source.`;
  }
  const x = (extra ?? {}) as Record<string, number | string | null>;
  const lines = [
    `<b>${fmtDate(date)}</b>`,
    `${r.pct_in_band.toFixed(2)}% of the day in band`,
    r.avg_hz != null ? `Average ${r.avg_hz.toFixed(3)} Hz` : null,
    r.fvi != null ? `FVI ${r.fvi.toFixed(4)}` : null,
    x.sd_hz != null ? `SD ${Number(x.sd_hz).toFixed(4)} Hz` : null,
    x.min_inst_hz != null && x.max_inst_hz != null
      ? `Range ${Number(x.min_inst_hz).toFixed(3)}–${Number(x.max_inst_hz).toFixed(3)} Hz`
      : null,
    x.hours_outside_49_9_50_05 != null ? `${Number(x.hours_outside_49_9_50_05).toFixed(1)} h outside the band` : null,
    x.source ? `Source: ${x.source} NLDC report` : null,
  ];
  return lines.filter(Boolean).join('<br/>');
}

/** Frequency memory: every day since Apr 2022 as a calendar band, quiet ink tones, gaps hatched. */
export function MemoryPanel() {
  const t = useT();
  const { theme, rt } = useUnistyles();
  const q = useDaily();
  const phone = rt.breakpoint === 'xs';

  const rows = q.data?.rows;
  const shaped = useMemo(
    () => calendarCells(rows ?? [], phone ? MEMORY_DAYS_PHONE : undefined),
    [rows, phone],
  );
  const years = useMemo(() => yearlyInBand(rows ?? []), [rows]);
  const latest = rows?.length ? rows[rows.length - 1] : null;

  const option = useMemo<EChartsOption>(() => {
    const { cells, weeks } = shaped;
    const values = cells.filter((c) => c.row?.pct_in_band != null);
    const gapCells = cells.filter((c) => c.row?.pct_in_band == null);
    const extras = new Map((rows ?? []).map((r) => [r.date, r as unknown as Record<string, unknown>]));
    return {
      animation: false,
      grid: { left: 34, right: 8, top: 4, bottom: 20 },
      tooltip: {
        backgroundColor: theme.colors.panel,
        borderColor: theme.colors.rule,
        textStyle: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 12 },
        formatter: (p: { data: [number, number, number | null, string] }) => {
          const date = p.data[3];
          const r = cells.find((c) => c.date === date)?.row ?? null;
          return rowTooltip(date, r, extras.get(date));
        },
      },
      xAxis: {
        type: 'category',
        data: weeks,
        axisTick: { show: false },
        axisLine: { show: false },
        axisLabel: {
          color: theme.colors.textDim,
          fontFamily: theme.font.sans,
          fontSize: 11,
          // label the first week of each year (and of each quarter on the phone's one-year band)
          interval: (i: number, v: string) => {
            const prev = weeks[i - 1];
            if (!prev) return true;
            return phone ? v.slice(5, 7) !== prev.slice(5, 7) && ['01', '04', '07', '10'].includes(v.slice(5, 7)) : v.slice(0, 4) !== prev.slice(0, 4);
          },
          formatter: (v: string) => (phone ? MONTHS[Number(v.slice(5, 7)) - 1] : v.slice(0, 4)),
        },
      },
      yAxis: {
        type: 'category',
        data: DOW,
        inverse: true,
        axisTick: { show: false },
        axisLine: { show: false },
        axisLabel: {
          color: theme.colors.textDim,
          fontFamily: theme.font.sans,
          fontSize: 10,
          interval: (i: number) => i % 2 === 0,
        },
      },
      visualMap: [
        { show: false, seriesIndex: 0, min: 40, max: 95, dimension: 2, inRange: { color: [...memory] } },
        // gap cells: one flat well tone; the decal draws the hatching
        { show: false, seriesIndex: 1, min: 0, max: 1, dimension: 2, inRange: { color: [theme.colors.well, theme.colors.well] } },
      ],
      series: [
        {
          type: 'heatmap',
          name: 'in band',
          data: values.map((c) => [c.week, c.dow, c.row!.pct_in_band, c.date]),
          itemStyle: { borderColor: theme.colors.panel, borderWidth: 1 },
          emphasis: { itemStyle: { borderColor: theme.focus, borderWidth: 1 } },
        },
        {
          type: 'heatmap',
          name: 'gap',
          data: gapCells.map((c) => [c.week, c.dow, 0, c.date]),
          itemStyle: {
            color: theme.colors.well,
            borderColor: theme.colors.panel,
            borderWidth: 1,
            decal: {
              symbol: 'rect',
              symbolSize: 1,
              color: theme.colors.textDim,
              dashArrayX: [1, 0],
              dashArrayY: [1, 2],
              rotation: -Math.PI / 4,
            },
          },
        },
      ],
    };
  }, [shaped, rows, theme, phone]);

  const days = rows?.length ?? 0;
  const gapCount = shaped.gaps.length;

  return (
    <Panel
      title={t('wall.memory')}
      provenance={q.data?.provenance ?? 'historical'}
      provenanceDetail={q.data?.source}
      loading={q.isPending}
      error={q.isError && !q.data}
      skeletonHeight={130}
      testID="panel-memory"
    >
      <View style={styles.body}>
        <View style={styles.summary}>
          {latest?.pct_in_band != null ? (
            <Text style={styles.latest}>
              <Text style={styles.latestNum}>{`${latest.pct_in_band.toFixed(1)}%`}</Text>
              {`  in band on ${fmtDate(latest.date)}`}
            </Text>
          ) : null}
          <View style={styles.years}>
            {years.map((y) => (
              <View key={y.year} style={styles.year} accessibilityLabel={t('wall.avg', { year: y.year, pct: y.pct.toFixed(1) })}>
                <Text style={styles.yearLabel}>{y.year}</Text>
                <Text style={styles.yearNum}>{`${y.pct.toFixed(1)}%`}</Text>
              </View>
            ))}
          </View>
          <Text style={styles.hint}>
            {t('wall.memoryHint', { n: days.toLocaleString('en-IN') })}
            {gapCount ? ` (${gapCount})` : ''}
          </Text>
        </View>
        <View style={styles.chart}>
          <EChart
            option={option}
            height={7 * 13 + 26}
            label={`Share of each day inside the IEGC band, ${days} days`}
            testID="memory-chart"
          />
        </View>
      </View>
    </Panel>
  );
}

const styles = StyleSheet.create((theme) => ({
  body: { flexDirection: { xs: 'column', xl: 'row' }, gap: 12, paddingHorizontal: 14, paddingBottom: 10 },
  summary: { width: { xs: '100%', xl: 320 }, gap: 8 },
  chart: { flex: 1, minWidth: 0 },
  latest: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13 },
  latestNum: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 20, fontVariant: ['tabular-nums'] },
  years: { flexDirection: 'row', flexWrap: 'wrap', gap: 12 },
  year: { gap: 0 },
  yearLabel: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11 },
  yearNum: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 14, fontVariant: ['tabular-nums'] },
  hint: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11 },
}));
