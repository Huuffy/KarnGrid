/**
 * Maintenance Gantt: one lane per crew, one bar per work order, a gold "now" line, day ticks.
 * Colour is status, never decoration: overdue red, high/critical priority orange, planned work gold-deep, done dim.
 */
import { useMemo, useState } from 'react';
import { Pressable, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

export interface GanttItem {
  id: string;
  title: string;
  kind: string;
  status: string;
  priority: string;
  start: string | null;
  end: string | null;
  planned: boolean;
  overdue: boolean;
  device_id: string | null;
  site_id?: string | null;
  sldc_code?: string | null;
}
export interface GanttLane {
  crew_id: string;
  org_unit?: string | null;
  owner?: string | null;
  owner_kind?: string | null;
  sldc_code?: string | null;
  items: GanttItem[];
}

const DAY = 86_400_000;
const fmtDay = new Intl.DateTimeFormat('en-IN', { timeZone: 'Asia/Kolkata', day: 'numeric', month: 'short' });
const fmtTime = new Intl.DateTimeFormat('en-IN', { timeZone: 'Asia/Kolkata', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false });

export function Gantt({ lanes, from, to, onSelect, maxLanes = 40, testID }: {
  lanes: GanttLane[]; from: string; to: string; onSelect?: (item: GanttItem, lane: GanttLane) => void; maxLanes?: number; testID?: string;
}) {
  const { theme } = useUnistyles();
  const [sel, setSel] = useState<string | null>(null);
  const [shown, setShown] = useState(maxLanes);
  const f = Date.parse(from);
  const t = Date.parse(to);
  const span = Math.max(1, t - f);
  const now = Date.now();
  const pct = (ms: number) => `${Math.min(100, Math.max(0, ((ms - f) / span) * 100))}%` as const;
  const ticks = useMemo(() => {
    const out: number[] = [];
    const step = span > 20 * DAY ? 7 * DAY : span > 6 * DAY ? DAY * 2 : DAY;
    const first = Math.ceil(f / DAY) * DAY;
    for (let x = first; x < t; x += step) out.push(x);
    return out;
  }, [f, t, span]);
  const sorted = useMemo(
    () => [...lanes].sort((a, b) => Number(b.items.some((i) => i.overdue)) - Number(a.items.some((i) => i.overdue)) || b.items.length - a.items.length),
    [lanes],
  );
  const color = (i: GanttItem) =>
    i.status === 'done' ? theme.colors.rule : i.overdue ? theme.rag.crit : i.priority === 'critical' || i.priority === 'high' ? theme.rag.warn : i.planned ? theme.gold.deep : theme.rag.none;
  const selected = sorted.flatMap((l) => l.items.map((i) => [i, l] as const)).find(([i]) => i.id === sel);
  if (!lanes.length) return <Text style={styles.dim}>No work orders in this window.</Text>;
  return (
    <View style={styles.wrap} testID={testID}>
      <View style={styles.axisRow}>
        <View style={styles.laneHead} />
        <View style={styles.track}>
          {ticks.map((x) => (
            <Text key={x} style={[styles.tick, { left: pct(x) }]}>{fmtDay.format(new Date(x))}</Text>
          ))}
        </View>
      </View>
      {sorted.slice(0, shown).map((l) => (
        <View key={l.crew_id} style={styles.lane}>
          <View style={styles.laneHead}>
            <Text style={styles.laneName} numberOfLines={1}>{l.org_unit ?? (l.crew_id === 'unassigned' ? 'Unassigned' : l.crew_id)}</Text>
            <Text style={styles.laneMeta} numberOfLines={1}>{[l.owner, l.crew_id !== 'unassigned' ? l.crew_id : null, `${l.items.length} order${l.items.length === 1 ? '' : 's'}`].filter(Boolean).join(' · ')}</Text>
          </View>
          <View style={[styles.track, styles.trackBody]}>
            {ticks.map((x) => <View key={x} style={[styles.grid, { left: pct(x) }]} />)}
            {now > f && now < t ? <View style={[styles.now, { left: pct(now) }]} /> : null}
            {l.items.map((i) => {
              const s = i.start ? Date.parse(i.start) : now;
              const e = i.end ? Date.parse(i.end) : s + 3_600_000;
              const left = ((Math.max(s, f) - f) / span) * 100;
              const width = Math.max(0.6, ((Math.min(e, t) - Math.max(s, f)) / span) * 100);
              return (
                <Pressable key={i.id} onPress={() => { setSel(i.id === sel ? null : i.id); onSelect?.(i, l); }}
                  style={[styles.bar, { left: `${left}%`, width: `${width}%`, backgroundColor: color(i) }, sel === i.id && styles.barSel]}
                  accessibilityRole="button" accessibilityLabel={`${i.title}, ${i.status}${i.overdue ? ', overdue' : ''}`} testID={`gantt-bar-${i.id}`} />
              );
            })}
          </View>
        </View>
      ))}
      {sorted.length > shown ? (
        <Pressable onPress={() => setShown((s) => s + 40)} style={{ paddingVertical: 8 }} accessibilityRole="button">
          <Text style={styles.link}>{`Show ${Math.min(40, sorted.length - shown)} more crews (${sorted.length - shown} left)`}</Text>
        </Pressable>
      ) : null}
      <View style={styles.legend}>
        {[['Overdue', theme.rag.crit], ['High priority', theme.rag.warn], ['Planned', theme.gold.deep], ['Open', theme.rag.none], ['Done', theme.colors.rule]].map(([k, c]) => (
          <View key={k} style={styles.legendItem}><View style={[styles.sw, { backgroundColor: c }]} /><Text style={styles.laneMeta}>{k}</Text></View>
        ))}
        <View style={styles.legendItem}><View style={[styles.sw, { backgroundColor: theme.gold.base, width: 2 }]} /><Text style={styles.laneMeta}>Now</Text></View>
      </View>
      {selected ? (
        <View style={styles.detail} testID="gantt-detail">
          <Text style={styles.cell}>{selected[0].title}</Text>
          <Text style={styles.laneMeta}>
            {`${selected[0].id} · ${selected[0].kind} · ${selected[0].status}${selected[0].overdue ? ' · overdue' : ''} · priority ${selected[0].priority}`}
          </Text>
          <Text style={styles.laneMeta}>
            {`${selected[0].start ? fmtTime.format(new Date(selected[0].start)) : '–'} → ${selected[0].end ? fmtTime.format(new Date(selected[0].end)) : '–'} IST · crew ${selected[1].org_unit ?? selected[1].crew_id}${selected[0].device_id ? ' · device ' + selected[0].device_id : ''}`}
          </Text>
        </View>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  wrap: { gap: 0 },
  dim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13 },
  axisRow: { flexDirection: 'row', height: 22 },
  laneHead: { width: { xs: 130, xl: 230 }, paddingRight: 10, justifyContent: 'center' },
  track: { flex: 1, position: 'relative' },
  trackBody: { height: 30, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  tick: { position: 'absolute', top: 2, color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11 },
  grid: { position: 'absolute', top: 0, bottom: 0, width: 1, backgroundColor: theme.colors.rule, opacity: 0.6 },
  now: { position: 'absolute', top: 0, bottom: 0, width: 2, backgroundColor: theme.gold.base },
  lane: { flexDirection: 'row', alignItems: 'stretch', minHeight: 34 },
  laneName: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  laneMeta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11 },
  bar: { position: 'absolute', top: 7, height: 16, borderRadius: 2, minWidth: 4 },
  barSel: { borderWidth: 2, borderColor: theme.colors.text },
  link: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  legend: { flexDirection: 'row', flexWrap: 'wrap', gap: 14, paddingTop: 10 },
  legendItem: { flexDirection: 'row', alignItems: 'center', gap: 5 },
  sw: { width: 14, height: 8, borderRadius: 1 },
  detail: { marginTop: 10, padding: 10, gap: 3, borderWidth: 1, borderColor: theme.colors.rule, backgroundColor: theme.colors.panel },
  cell: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 14 },
}));
