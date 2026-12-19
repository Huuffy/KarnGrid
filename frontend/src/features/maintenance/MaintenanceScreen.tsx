/**
 * Maintenance (S13): every work order in scope on one Gantt (crew lanes), the open work list with dispatch / cancel,
 * and the preventive plans. Work orders come from alerts (dispatch), predictive models (M33) and plans.
 */
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { router } from 'expo-router';
import { useMemo, useState } from 'react';
import { Pressable, ScrollView, Text, TextInput, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { Gantt } from '../../components/charts/Gantt';
import { maintApi, type WorkOrder } from '../../lib/api/maint';
import type { User } from '../../lib/api/types';
import { useRealtime } from '../../lib/ws/realtime';

const n = (x: number | null | undefined) => (x == null ? '–' : x.toLocaleString('en-IN'));
const IST = new Intl.DateTimeFormat('en-IN', { timeZone: 'Asia/Kolkata', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false });
const WINDOWS = [
  { key: '7', label: 'Last 7 days + next 7', back: 7, fwd: 7 },
  { key: '30', label: 'Last 7 days + next 30', back: 7, fwd: 30 },
  { key: '90', label: 'Last 30 days + next 90', back: 30, fwd: 90 },
] as const;
const OWNERS = [
  { key: 'all', label: 'All owners' }, { key: 'discom', label: 'DISCOM' }, { key: 'stu', label: 'STU' }, { key: 'pgcil', label: 'POWERGRID' },
] as const;

function Kpi({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <View style={styles.kpi}>
      <Text style={[styles.kpiValue, tone ? { color: tone } : null]}>{value}</Text>
      <Text style={styles.kpiLabel}>{label}</Text>
    </View>
  );
}

export function MaintenanceScreen({ user }: { user: User }) {
  const { theme } = useUnistyles();
  const qc = useQueryClient();
  const can = user.permissions.includes('task:act');
  const [win, setWin] = useState<(typeof WINDOWS)[number]['key']>('30');
  const [owner, setOwner] = useState<(typeof OWNERS)[number]['key']>('all');
  const [overdueOnly, setOverdueOnly] = useState(false);
  const [q, setQ] = useState('');
  const w = WINDOWS.find((x) => x.key === win)!;
  const range = useMemo(() => {
    const now = Date.now();
    return { from: new Date(now - w.back * 86_400_000).toISOString(), to: new Date(now + w.fwd * 86_400_000).toISOString() };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [win]);
  const { messages } = useRealtime(['tasks'], 50);
  const sum = useQuery({ queryKey: ['maint', 'summary', messages.length], queryFn: maintApi.summary, refetchInterval: 30_000 });
  const gantt = useQuery({ queryKey: ['maint', 'gantt', win, messages.length], queryFn: () => maintApi.gantt(range.from, range.to), refetchInterval: 30_000 });
  const items = useQuery({ queryKey: ['maint', 'items', messages.length], queryFn: () => maintApi.items('open'), refetchInterval: 30_000 });
  const plans = useQuery({ queryKey: ['maint', 'plans'], queryFn: maintApi.plans, staleTime: 30 * 60_000 });
  const act = useMutation({
    mutationFn: async ({ id, action }: { id: string; action: 'dispatch' | 'cancel' }) =>
      action === 'dispatch' ? maintApi.dispatch(id) : maintApi.cancel(id, 'cancelled from the maintenance screen'),
    onSettled: () => void qc.invalidateQueries({ queryKey: ['maint'] }),
  });

  const f = q.trim().toLowerCase();
  const lanes = useMemo(() => (gantt.data?.lanes ?? [])
    .filter((l) => owner === 'all' || l.owner_kind === owner)
    .map((l) => ({ ...l, items: overdueOnly ? l.items.filter((i) => i.overdue) : l.items }))
    .filter((l) => l.items.length)
    .filter((l) => !f || [l.org_unit, l.owner, l.crew_id, ...l.items.map((i) => i.title + ' ' + (i.device_id ?? ''))].join(' ').toLowerCase().includes(f)),
  [gantt.data, owner, overdueOnly, f]);
  const list = useMemo(() => (items.data ?? [])
    .filter((o) => !overdueOnly || o.overdue)
    .filter((o) => !f || `${o.title} ${o.device_id} ${o.crew_id} ${o.sldc_code}`.toLowerCase().includes(f))
    .sort((a, b) => Number(b.overdue) - Number(a.overdue) || (a.due ?? 9e12) - (b.due ?? 9e12)), [items.data, overdueOnly, f]);

  const s = sum.data;
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="maintenance">
      <View style={{ gap: 2 }}>
        <Text style={styles.h1} role="heading" aria-level={1}>Maintenance and tasks</Text>
        <Text style={styles.dim}>Every work order in your scope by crew: from alerts (crew dispatch), predictive models and preventive plans. Live: refreshes on every task event.</Text>
      </View>
      <View style={styles.kpis}>
        <Kpi label="open work orders" value={n(s?.open)} />
        <Kpi label="overdue" value={n(s?.overdue)} tone={s?.overdue ? theme.rag.crit : undefined} />
        <Kpi label="due in 7 days" value={n(s?.due_7d)} />
        <Kpi label="from alerts" value={n(s?.by_kind.incident)} />
        <Kpi label="scheduled" value={n(s?.by_kind.scheduled)} />
        <Kpi label="predictive proposed" value={n(s?.predictive_proposed)} />
        <Kpi label="done, last 30 days" value={n(s?.done_30d)} />
      </View>
      <View style={styles.filters}>
        {WINDOWS.map((x) => (
          <Pressable key={x.key} onPress={() => setWin(x.key)} style={[styles.chip, win === x.key && styles.chipOn]} accessibilityRole="button" aria-pressed={win === x.key}>
            <Text style={styles.chipText}>{x.label}</Text>
          </Pressable>
        ))}
        <View style={styles.sep} />
        {OWNERS.map((x) => (
          <Pressable key={x.key} onPress={() => setOwner(x.key)} style={[styles.chip, owner === x.key && styles.chipOn]} accessibilityRole="button" aria-pressed={owner === x.key}>
            <Text style={styles.chipText}>{x.label}</Text>
          </Pressable>
        ))}
        <Pressable onPress={() => setOverdueOnly((v) => !v)} style={[styles.chip, overdueOnly && styles.chipOn]} accessibilityRole="button" aria-pressed={overdueOnly} testID="overdue-only">
          <Text style={styles.chipText}>Overdue only</Text>
        </Pressable>
        <TextInput value={q} onChangeText={setQ} placeholder="Find a crew, unit, device or task" placeholderTextColor="#8A8478" style={styles.search} accessibilityLabel="Filter" />
      </View>

      <View style={styles.block}>
        <View style={styles.blockHead}>
          <Text style={styles.h2}>Schedule by crew</Text>
          <Text style={styles.dim}>{gantt.isLoading ? 'Loading…' : `${n(lanes.length)} crews, ${n(lanes.reduce((a, l) => a + l.items.length, 0))} work orders. Tap a bar for details.`}</Text>
        </View>
        {gantt.data ? <Gantt lanes={lanes} from={gantt.data.from} to={gantt.data.to} testID="gantt" /> : null}
      </View>

      <View style={styles.split}>
        <View style={styles.wide}>
          <View style={styles.blockHead}>
            <Text style={styles.h2}>Open work orders</Text>
            <Text style={styles.dim}>{`${n(list.length)} shown, overdue first, then by due time`}</Text>
          </View>
          {list.slice(0, 100).map((o: WorkOrder) => (
            <View key={o.id} style={styles.row} testID="wo-row">
              <Text style={[styles.badge, { color: o.overdue ? theme.rag.crit : o.priority === 'high' || o.priority === 'critical' ? theme.rag.warn : theme.colors.textDim }]}>
                {o.overdue ? 'Overdue' : o.priority}
              </Text>
              <View style={{ flex: 1, gap: 2, minWidth: 0 }}>
                <Text style={styles.cell} numberOfLines={1}>{o.title}</Text>
                <View style={styles.inline}>
                  {o.device_id ? (
                    <Pressable onPress={() => router.push({ pathname: '/grid', params: { n: 'DEV:' + o.device_id, tab: 'maintenance' } })} accessibilityRole="link">
                      <Text style={styles.mono}>{o.device_id}</Text>
                    </Pressable>
                  ) : null}
                  <Text style={styles.meta}>
                    {`${o.id} · ${o.kind} · ${o.status} · ${o.sldc_code ?? ''} · crew ${o.crew_id ?? 'unassigned'}${o.due ? ` · due ${IST.format(new Date(o.due * 1000))}` : ''}${o.route ? ` · ${o.route.distance_km} km, ${Math.round(o.route.duration_min)} min (${o.route.label})` : ''}`}
                  </Text>
                </View>
              </View>
              {can && o.status !== 'dispatched' && o.status !== 'in_progress' ? (
                <Pressable style={styles.btn} onPress={() => act.mutate({ id: o.id, action: 'dispatch' })} accessibilityRole="button"><Text style={styles.btnText}>Dispatch</Text></Pressable>
              ) : null}
              {can ? (
                <Pressable style={styles.btnGhost} onPress={() => act.mutate({ id: o.id, action: 'cancel' })} accessibilityRole="button"><Text style={styles.meta}>Cancel</Text></Pressable>
              ) : null}
            </View>
          ))}
          {act.isError ? <Text style={[styles.meta, { color: theme.rag.crit }]}>{String((act.error as { response?: { data?: { detail?: string } } })?.response?.data?.detail ?? act.error)}</Text> : null}
        </View>
        <View style={styles.narrow}>
          <View style={styles.blockHead}>
            <Text style={styles.h2}>Preventive plans</Text>
            <Text style={styles.dim}>Schedule one from a site in Grid › site › Maintenance.</Text>
          </View>
          {(plans.data?.plans ?? []).map((p) => (
            <View key={p.id} style={styles.plan}>
              <Text style={styles.cellStrong}>{p.name}</Text>
              <Text style={styles.meta}>{`every ${p.interval_days} days · ${p.duration_h} h per device · skill ${p.skill} · ${p.device_classes.join(', ')}`}</Text>
              <Text style={styles.meta} numberOfLines={2}>{p.checklist.slice(0, 3).join(' · ')}</Text>
            </View>
          ))}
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
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17, flexShrink: 1 },
  mono: { color: theme.gold.text, fontFamily: theme.font.mono, fontSize: 12 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14, flexShrink: 1 },
  cellStrong: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 14 },
  kpis: { flexDirection: 'row', flexWrap: 'wrap', gap: { xs: 18, xl: 32 }, paddingVertical: 12, borderTopWidth: 1, borderBottomWidth: 1, borderColor: theme.colors.rule },
  kpi: { gap: 2, minWidth: 80 },
  kpiValue: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 20, xl: 26 }, fontVariant: ['tabular-nums'] },
  kpiLabel: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  filters: { flexDirection: 'row', flexWrap: 'wrap', gap: 6, alignItems: 'center' },
  chip: { paddingHorizontal: 10, paddingVertical: 5, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 14 },
  chipOn: { borderColor: theme.gold.base, backgroundColor: theme.colors.well },
  chipText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  sep: { width: 1, height: 20, backgroundColor: theme.colors.rule, marginHorizontal: 6 },
  search: { minWidth: 240, flexGrow: 1, color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13, borderWidth: 1, borderColor: theme.colors.rule, paddingHorizontal: 10, paddingVertical: 6, backgroundColor: theme.colors.panel },
  block: { gap: 8 },
  blockHead: { gap: 2, paddingBottom: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  split: { flexDirection: { xs: 'column', xl: 'row' }, gap: 28 },
  wide: { flex: 3, minWidth: 0 },
  narrow: { flex: 2, minWidth: 0 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  inline: { flexDirection: 'row', alignItems: 'center', gap: 8, flexWrap: 'wrap' },
  badge: { width: 64, fontFamily: theme.font.sansSemi, fontSize: 12, textTransform: 'capitalize' },
  btn: { paddingHorizontal: 10, paddingVertical: 6, borderWidth: 1, borderColor: theme.gold.deep, borderRadius: 2 },
  btnText: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  btnGhost: { paddingHorizontal: 6, paddingVertical: 6 },
  plan: { gap: 2, paddingVertical: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
}));
