/**
 * Tabs scoped to the hierarchy node: alerts, attacks, teams to contact, maintenance
 * Gantt and risk; at device level the passport tabs (exposure, isolate). Every list is fetched for exactly the node:
 * national (all), region, state (server filters), or the device set under an owner / org unit / site.
 */
import { useMutation, useQueries, useQuery, useQueryClient } from '@tanstack/react-query';
import { router } from 'expo-router';
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Pressable, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { Gantt } from '../../components/charts/Gantt';
import { hierApi, type HierNode } from '../../lib/api/hier';
import { maintApi } from '../../lib/api/maint';
import { useSession } from '../../stores/session';
import { alertsApi, riskApi, type Alert, type CyberAlert } from '../../lib/api/ops';
import type { User } from '../../lib/api/types';
import type { RtMessage } from '../../lib/ws/realtime';
import { domainParam, targetInfo, useTarget, type Target } from '../../stores/target';
import { IsolatePanel } from '../register/RegisterScreen';
import { DeviceHistory } from './DeviceHistory';

export type TabKey = 'alerts' | 'attacks' | 'teams' | 'maintenance' | 'risk' | 'exposure' | 'history' | 'isolate';

const n = (x: number | null | undefined) => (x == null ? '–' : x.toLocaleString('en-IN'));
const ago = (ts: number) => {
  const s = Math.max(0, Date.now() / 1000 - ts);
  return s < 3600 ? `${Math.round(s / 60)} min` : s < 86400 ? `${(s / 3600).toFixed(1)} h` : `${Math.round(s / 86400)} d`;
};
const BELOW_STATE = new Set(['owner', 'circle', 'division', 'subdivision', 'maintenance_unit', 'site']);

function goNode(id: string, tab?: TabKey) {
  router.push({ pathname: '/grid', params: tab ? { n: id, tab } : { n: id } });
}

/** Device ids under an owner / org unit / site (cached); null when the node is filtered by the server instead. */
function useNodeDevices(d: HierNode) {
  const below = BELOW_STATE.has(d.node.level);
  return useQuery({ queryKey: ['hier-devices', d.node.id], queryFn: () => hierApi.devices(d.node.id), enabled: below, staleTime: 5 * 60_000 });
}

function Section({ title, sub, children, testID }: { title: string; sub?: string; children: ReactNode; testID?: string }) {
  return (
    <View style={styles.section} testID={testID}>
      <View style={styles.sectionHead}>
        <Text style={styles.h3}>{title}</Text>
        {sub ? <Text style={styles.dim}>{sub}</Text> : null}
      </View>
      {children}
    </View>
  );
}

// ---------------------------------------------------------------- alerts
function AlertsTab({ d, user, liveSeq }: { d: HierNode; user: User; liveSeq: number }) {
  const { theme } = useUnistyles();
  const qc = useQueryClient();
  const target = useTarget((s) => s.target);
  const dom = domainParam(target);
  const devs = useNodeDevices(d);
  const lvl = d.node.level;
  const key = ['node-alerts', d.node.id, dom];
  const q = useQuery({
    queryKey: key,
    enabled: !BELOW_STATE.has(lvl) || !!devs.data,
    refetchInterval: 10_000,
    queryFn: async (): Promise<{ items: Alert[]; total?: number }> => {
      if (lvl === 'nldc') return { items: await hierApi.alertsWhere({ domain: dom }) };
      if (lvl === 'rldc') return { items: await hierApi.alertsWhere({ region: d.region ?? undefined, domain: dom }) };
      if (lvl === 'sldc') return { items: await hierApi.alertsWhere({ sldc_code: d.area ?? undefined, domain: dom }) };
      if (lvl === 'device') return { items: await hierApi.alertsWhere({ device_id: d.node.id.slice(4), domain: dom }) };
      return hierApi.alertsFor(devs.data!.device_ids, 200, dom);
    },
  });
  useEffect(() => { if (liveSeq) void qc.invalidateQueries({ queryKey: ['node-alerts', d.node.id] }); }, [liveSeq, d.node.id, qc]);
  const can = user.permissions.includes('alert:act');
  const act = useMutation({
    mutationFn: async ({ id, action }: { id: string; action: 'ack' | 'dispatch' }) => (action === 'dispatch' ? alertsApi.dispatch(id) : alertsApi.act(id, 'ack')),
    onSettled: () => void qc.invalidateQueries({ queryKey: ['node-alerts', d.node.id] }),
  });
  const sevColor = (s: string) => (s === 'critical' ? theme.rag.crit : s === 'high' ? theme.rag.warn : s === 'medium' ? theme.gold.text : theme.colors.textDim);
  const items = q.data?.items ?? [];
  const bySev = items.reduce<Record<string, number>>((o, a) => ((o[a.severity] = (o[a.severity] ?? 0) + 1), o), {});
  return (
    <Section title="Open alerts" testID="tab-alerts-body"
      sub={q.isLoading ? 'Loading…' : q.isError ? 'Alerts unavailable' : `${n(q.data?.total ?? items.length)} open${target !== 'all' ? ` on ${targetInfo(target).label}` : ''} · ${['critical', 'high', 'medium', 'low'].filter((k) => bySev[k]).map((k) => `${bySev[k]} ${k}`).join(', ') || 'none'} · live`}>
      {items.length === 0 && !q.isLoading ? <Text style={styles.dim}>No open alerts here.</Text> : null}
      {items.slice(0, 80).map((a) => (
        <View key={a.alert_id} style={styles.row}>
          <Text style={[styles.badge, { color: sevColor(a.severity) }]}>{a.severity}</Text>
          <View style={{ flex: 1, gap: 2, minWidth: 0 }}>
            <Text style={styles.cell} numberOfLines={1}>{a.title}</Text>
            <View style={styles.inline}>
              {a.device_id ? (
                <Pressable onPress={() => goNode('DEV:' + a.device_id)} accessibilityRole="link"><Text style={styles.mono}>{a.device_id}</Text></Pressable>
              ) : null}
              <Text style={styles.meta}>{`${a.sldc_code ?? ''} · opened ${ago(a.ts_open)} ago · ${a.count}× · ${a.state}${a.sla_breached ? ' · past SLA' : ''}${a.task_id ? ' · crew dispatched' : ''}`}</Text>
            </View>
          </View>
          {can && a.state === 'new' ? (
            <Pressable style={styles.btn} onPress={() => act.mutate({ id: a.alert_id, action: 'ack' })} accessibilityRole="button" testID="alert-ack">
              <Text style={styles.btnText}>Acknowledge</Text>
            </Pressable>
          ) : null}
          {can && !a.task_id && a.state !== 'resolved' ? (
            <Pressable style={styles.btn} onPress={() => act.mutate({ id: a.alert_id, action: 'dispatch' })} accessibilityRole="button" testID="alert-dispatch">
              <Text style={styles.btnText}>Dispatch crew</Text>
            </Pressable>
          ) : null}
        </View>
      ))}
      {items.length > 80 ? <Text style={styles.dim}>{`Showing the 80 most severe; open Respond for the full queue.`}</Text> : null}
    </Section>
  );
}

// ---------------------------------------------------------------- attacks
function AttacksTab({ d }: { d: HierNode }) {
  const { theme } = useUnistyles();
  const target = useTarget((s) => s.target);
  const dom = domainParam(target);
  const devs = useNodeDevices(d);
  const lvl = d.node.level;
  const q = useQuery({
    queryKey: ['node-cyber', d.node.id, dom],
    enabled: !BELOW_STATE.has(lvl) || !!devs.data,
    refetchInterval: 15_000,
    queryFn: async (): Promise<CyberAlert[]> => {
      if (lvl === 'nldc') return hierApi.cyberWhere({ domain: dom });
      if (lvl === 'rldc') return hierApi.cyberWhere({ region: d.region ?? undefined, domain: dom });
      if (lvl === 'device') return hierApi.cyberWhere({ device_id: d.node.id.slice(4), domain: dom });
      const all = await hierApi.cyberWhere({ sldc_code: d.area ?? undefined, domain: dom, limit: 1000 });
      if (lvl === 'sldc') return all;
      const set = new Set(devs.data!.device_ids);
      return all.filter((a) => a.device_id && set.has(a.device_id));
    },
  });
  const items = q.data ?? [];
  const pc = (p: string) => (p === 'P1' ? theme.rag.crit : p === 'P2' ? theme.rag.warn : theme.colors.textDim);
  const classes = items.reduce<Record<string, number>>((o, a) => ((o[a.canonical_class] = (o[a.canonical_class] ?? 0) + 1), o), {});
  return (
    <Section title="Cyber detections" testID="tab-attacks-body"
      sub={q.isLoading ? 'Loading…' : q.isError ? 'Detections unavailable' : `${n(items.length)} open · ${Object.entries(classes).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, v]) => `${k.replace(/_/g, ' ')} ${v}`).join(', ') || 'none'}`}>
      {items.length === 0 && !q.isLoading ? <Text style={styles.dim}>No open cyber detection here.</Text> : null}
      {items.slice(0, 60).map((a) => (
        <View key={a.alert_id} style={styles.row}>
          <Text style={[styles.badge, { color: pc(a.priority) }]}>{a.priority}</Text>
          <View style={{ flex: 1, gap: 2, minWidth: 0 }}>
            <Text style={styles.cell} numberOfLines={1}>{a.title}</Text>
            <View style={styles.inline}>
              {a.device_id ? (
                <Pressable onPress={() => goNode('DEV:' + a.device_id)} accessibilityRole="link"><Text style={styles.mono}>{a.device_id}</Text></Pressable>
              ) : null}
              <Text style={styles.meta}>{`${a.canonical_class.replace(/_/g, ' ')} · ${targetInfo((a as unknown as { domain?: Target }).domain ?? 'grid').short} · ${a.enrichment?.killchain_stage ?? ''} · ${a.techniques.slice(0, 2).join(' ')} · ${ago(a.ts)} ago · ${a.source}`}</Text>
            </View>
          </View>
        </View>
      ))}
      {items.length ? (
        <Pressable onPress={() => router.navigate('/respond')} style={styles.linkRow} accessibilityRole="link">
          <Text style={styles.link}>Work these in Respond (acknowledge, verdict, isolate, escalate)</Text>
        </Pressable>
      ) : null}
    </Section>
  );
}

// ---------------------------------------------------------------- teams
function Person({ p }: { p: { person_name: string; designation: string; shift: string; phone?: string; phone_masked?: string } }) {
  return (
    <View style={styles.person}>
      <Text style={styles.cell}>{p.person_name}</Text>
      <Text style={styles.meta}>{`${p.designation} · shift ${p.shift} · ${p.phone ?? p.phone_masked ?? ''}`}</Text>
    </View>
  );
}

function TeamsTab({ d }: { d: HierNode }) {
  const lvl = d.node.level;
  const contactId = lvl === 'device' ? d.node.id.slice(4) : lvl === 'site' ? d.node.id.split(':').slice(2).join(':') : null;
  const contacts = useQuery({ queryKey: ['contacts', contactId], queryFn: () => hierApi.contacts(contactId!), enabled: !!contactId, staleTime: 60_000 });
  const devs = useQuery({ queryKey: ['hier-crews', d.node.id], queryFn: () => hierApi.devices(d.node.id, false),
    enabled: lvl === 'sldc' || lvl === 'owner' || ['circle', 'division', 'subdivision', 'maintenance_unit'].includes(lvl), staleTime: 5 * 60_000 });
  const top = (devs.data?.crews ?? []).slice(0, 12);
  const crewQs = useQueries({ queries: top.map((c) => ({ queryKey: ['crew', c.crew_id], queryFn: () => hierApi.crew(c.crew_id), staleTime: 5 * 60_000 })) });
  if (lvl === 'nldc' || lvl === 'rldc') {
    return (
      <Section title="Teams to contact" sub="Field teams are organised per state: DISCOM circle → division → sub-division, plus STU and POWERGRID maintenance units.">
        <Text style={styles.dim}>Pick a state on the map or in the list to see its teams.</Text>
      </Section>
    );
  }
  if (contactId) {
    return (
      <Section title="Team to contact" testID="tab-teams-body"
        sub={contacts.isLoading ? 'Finding the responsible crew and the nearest crews…' : 'Responsible crew first, then the nearest crews by distance (straight-line ETA; routing refines it on dispatch). People and phones are synthetic.'}>
        {(contacts.data?.crews ?? []).map((c) => (
          <View key={c.crew_id} style={styles.card}>
            <View style={styles.inline}>
              <Text style={styles.cellStrong}>{c.org_unit ? `${c.org_unit.name} (${c.org_unit.owner})` : c.crew_id}</Text>
              {c.responsible ? <Text style={styles.tag}>responsible</Text> : null}
            </View>
            <Text style={styles.meta}>{`${c.crew_id} · ${c.distance_km} km · about ${c.eta_min_estimated} min · skills ${c.skills}`}</Text>
            <View style={styles.people}>{c.people.map((p) => <Person key={p.person_id} p={p} />)}</View>
          </View>
        ))}
      </Section>
    );
  }
  return (
    <Section title="Teams responsible here" testID="tab-teams-body"
      sub={devs.isLoading ? 'Loading…' : `${n(devs.data?.crews.length)} crews cover the ${n(devs.data?.devices)} devices; the 12 with the most devices are shown. People and phones are synthetic.`}>
      {top.map((c, i) => {
        const cd = crewQs[i]?.data;
        const unit = cd?.org_chain[cd.org_chain.length - 1];
        return (
          <View key={c.crew_id} style={styles.card}>
            <Text style={styles.cellStrong}>{unit ? `${unit.name} (${unit.owner})` : c.crew_id}</Text>
            <Text style={styles.meta}>
              {`${c.crew_id} · ${n(c.devices)} devices · ${cd?.org_chain.map((o) => o.name).join(' › ') ?? ''}${cd?.base_place ? ` · based near ${cd.base_place.name}` : ''}${cd ? ` · skills ${cd.skills.join(', ')}` : ''}`}
            </Text>
            <View style={styles.people}>{(cd?.roster ?? []).map((p) => <Person key={p.person_id} p={p} />)}</View>
          </View>
        );
      })}
    </Section>
  );
}

// ---------------------------------------------------------------- maintenance
function MaintenanceTab({ d }: { d: HierNode }) {
  const lvl = d.node.level;
  const devs = useNodeDevices(d);
  const q = useQuery({ queryKey: ['gantt'], queryFn: hierApi.gantt, refetchInterval: 30_000 });
  const lanes = useMemo(() => {
    const all = q.data?.lanes ?? [];
    if (lvl === 'nldc') return all;
    if (lvl === 'rldc') {
      const states = new Set(d.children.map((c) => c.code));
      return all.filter((l) => states.has(l.sldc_code ?? '') || l.items.some((i) => states.has(i.sldc_code ?? '')));
    }
    if (lvl === 'sldc') return all.filter((l) => l.sldc_code === d.area || l.items.some((i) => i.sldc_code === d.area));
    if (lvl === 'device') {
      const id = d.node.id.slice(4);
      return all.map((l) => ({ ...l, items: l.items.filter((i) => i.device_id === id) })).filter((l) => l.items.length);
    }
    const set = new Set(devs.data?.device_ids ?? []);
    const crews = new Set(devs.data?.crew_ids ?? []);
    return all.map((l) => ({ ...l, items: l.items.filter((i) => (i.device_id && set.has(i.device_id)) || crews.has(l.crew_id)) })).filter((l) => l.items.length);
  }, [q.data, lvl, d, devs.data]);
  const orders = lanes.reduce((s, l) => s + l.items.length, 0);
  const overdue = lanes.reduce((s, l) => s + l.items.filter((i) => i.overdue).length, 0);
  return (
    <Section title="Maintenance and tasks" testID="tab-maintenance-body"
      sub={q.isLoading ? 'Loading…' : `${n(orders)} work orders across ${n(lanes.length)} crews, ${n(overdue)} overdue · last 7 days to the next 30`}>
      {q.data ? <Gantt lanes={lanes} from={q.data.from} to={q.data.to} testID="node-gantt" /> : null}
      {lvl === 'site' ? <SchedulePlan d={d} crewId={devs.data?.crews[0]?.crew_id} /> : null}
      <Pressable onPress={() => router.navigate('/maintenance')} style={styles.linkRow} accessibilityRole="link">
        <Text style={styles.link}>Open the full maintenance schedule</Text>
      </Pressable>
    </Section>
  );
}

/** Site level: schedule a preventive plan for the site's devices (sequenced back to back, assigned to the site's crew). */
function SchedulePlan({ d, crewId }: { d: HierNode; crewId?: string }) {
  const qc = useQueryClient();
  const user = useSession((s) => s.user);
  const plans = useQuery({ queryKey: ['maint', 'plans'], queryFn: maintApi.plans, staleTime: 30 * 60_000 });
  const classes = new Set(d.children.map((c) => c.class));
  const fit = (plans.data?.plans ?? []).filter((p) => p.device_classes.some((c) => classes.has(c)));
  const [pick, setPick] = useState<string | null>(null);
  const [days, setDays] = useState(1);
  const siteId = d.node.id.split(':').slice(2).join(':');
  const start = useMemo(() => {
    const t = new Date(Date.now() + days * 86_400_000);
    t.setUTCHours(3, 30, 0, 0);   // 09:00 IST
    return t;
  }, [days]);
  const gen = useMutation({
    mutationFn: () => maintApi.generate(pick!, siteId, start.toISOString(), crewId),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ['gantt'] }); void qc.invalidateQueries({ queryKey: ['maint'] }); },
  });
  if (!user?.permissions.includes('task:act') || !fit.length) return null;
  return (
    <View style={styles.card} testID="schedule-plan">
      <Text style={styles.cellStrong}>Schedule preventive maintenance at this site</Text>
      <View style={styles.inline}>
        {fit.map((p) => (
          <Pressable key={p.id} onPress={() => setPick(p.id)} style={[styles.btn, pick === p.id && { backgroundColor: '#3A3218' }]} accessibilityRole="button" aria-pressed={pick === p.id}>
            <Text style={styles.btnText}>{p.name}</Text>
          </Pressable>
        ))}
      </View>
      <View style={styles.inline}>
        <Text style={styles.meta}>Start</Text>
        {[1, 2, 7].map((k) => (
          <Pressable key={k} onPress={() => setDays(k)} style={[styles.btn, days === k && { backgroundColor: '#3A3218' }]} accessibilityRole="button">
            <Text style={styles.btnText}>{k === 1 ? 'tomorrow 09:00' : `in ${k} days`}</Text>
          </Pressable>
        ))}
        <Text style={styles.meta}>{`crew ${crewId ?? 'unassigned'}`}</Text>
        <Pressable disabled={!pick || gen.isPending} onPress={() => gen.mutate()} style={[styles.btn, (!pick || gen.isPending) && { opacity: 0.5 }]} accessibilityRole="button" testID="schedule-go">
          <Text style={styles.btnText}>{gen.isPending ? 'Scheduling…' : 'Create work orders'}</Text>
        </Pressable>
      </View>
      {gen.data ? <Text style={styles.meta}>{`${gen.data.length} work orders created: ${gen.data.map((w) => w.id).slice(0, 4).join(', ')}${gen.data.length > 4 ? '…' : ''}`}</Text> : null}
      {gen.isError ? <Text style={styles.meta}>{String((gen.error as { response?: { data?: { detail?: string } } })?.response?.data?.detail ?? gen.error)}</Text> : null}
    </View>
  );
}

// ---------------------------------------------------------------- risk
function RiskTab({ d }: { d: HierNode }) {
  const { theme } = useUnistyles();
  const lvl = d.node.level;
  const devs = useNodeDevices(d);
  const q = useQuery({
    queryKey: ['node-risk', d.node.id],
    enabled: !BELOW_STATE.has(lvl) || !!devs.data,
    staleTime: 60_000,
    queryFn: async () => {
      if (lvl === 'nldc') return hierApi.riskTop({ limit: 50 });
      if (lvl === 'rldc') return hierApi.riskTop({ region: d.region ?? undefined, limit: 50 });
      const r = await hierApi.riskTop({ sldc_code: d.area ?? undefined, limit: lvl === 'sldc' ? 50 : 500 });
      if (lvl === 'sldc') return r;
      const set = new Set(devs.data!.device_ids);
      return { ...r, items: r.items.filter((x) => set.has(x.device_id)).slice(0, 50) };
    },
  });
  const tone = (r: string) => (r === 'red' ? theme.rag.crit : r === 'amber' ? theme.rag.warn : theme.rag.ok);
  return (
    <Section title="Highest cyber risk" testID="tab-risk-body" sub={q.data?.method ? `Score 0–100 = likelihood × impact, raised for chokepoints. ${q.data.method}` : 'Loading…'}>
      {(q.data?.items ?? []).length === 0 && !q.isLoading ? <Text style={styles.dim}>No scored device here.</Text> : null}
      {(q.data?.items ?? []).slice(0, 25).map((r) => (
        <Pressable key={r.device_id} onPress={() => goNode('DEV:' + r.device_id, 'exposure')} style={styles.row} accessibilityRole="link">
          <Text style={[styles.score, { color: tone(r.rag) }]}>{r.score.toFixed(1)}</Text>
          <View style={{ flex: 1, gap: 2 }}>
            <Text style={styles.mono}>{r.device_id}</Text>
            <Text style={styles.meta}>{`${r.class} · likelihood ${(r.likelihood * 100).toFixed(0)}% · impact ${(r.impact * 100).toFixed(0)}% · chokepoint ${(r.chokepoint * 100).toFixed(0)}%${r.kev ? ' · known-exploited CVE' : ''}`}</Text>
          </View>
        </Pressable>
      ))}
      <Pressable onPress={() => router.navigate('/paths')} style={styles.linkRow} accessibilityRole="link">
        <Text style={styles.link}>See attack paths and blast radius</Text>
      </Pressable>
    </Section>
  );
}

// ---------------------------------------------------------------- device passport: exposure
function ExposureTab({ d }: { d: HierNode }) {
  const { theme } = useUnistyles();
  const id = d.node.id.slice(4);
  const reg = useQuery({ queryKey: ['register', id], queryFn: () => hierApi.register(id), staleTime: 5 * 60_000 });
  const ex = useQuery({ queryKey: ['explain', id], queryFn: () => riskApi.explain(id), staleTime: 60_000 });
  const rec = useQuery({ queryKey: ['recs', id], queryFn: () => riskApi.recommendations(id), staleTime: 5 * 60_000 });
  const blast = useQuery({ queryKey: ['blast', id], queryFn: () => riskApi.blast(id), staleTime: 5 * 60_000 });
  const topo = useQuery({ queryKey: ['topo', id], queryFn: () => hierApi.topology(id), staleTime: 5 * 60_000, retry: false });
  const dev = reg.data?.device as Record<string, string | number | boolean | null> | undefined;
  const facts: Array<[string, string]> = dev ? [
    ['Vendor / model', `${dev.vendor ?? '–'} ${dev.model ?? ''}`],
    ['Firmware', `${dev.firmware_version ?? '–'} (${String(dev.firmware_date ?? '').slice(0, 10)})${dev.firmware_signed ? ', signed' : ', unsigned'}`],
    ['Patch lag', `${dev.patch_lag_days ?? '–'} days${dev.eol ? ', end of life' : ''}`],
    ['Network', `${dev.network_zone ?? '–'}, Purdue level ${dev.purdue_level ?? '–'}`],
    ['Protocols', `${dev.protocols ?? '–'} (secured: ${dev.protocols_secured ?? '–'})`],
    ['Open ports', String(dev.open_ports ?? '–')],
    ['Exposure', `${dev.internet_exposed ? 'internet-exposed' : 'not internet-exposed'}, ${dev.vendor_remote_access ? 'vendor remote access' : 'no vendor remote access'}, ${dev.default_creds_changed ? 'default credentials changed' : 'DEFAULT CREDENTIALS'}`],
    ['Supply chain', `${dev.country_of_origin ?? '–'}${dev.prior_reference_country ? ' (prior-reference country)' : ''}, lab ${dev.lab_certificate ?? '–'}, IEC 62443 ${dev.iec62443_certified ? 'yes' : 'no'}, SBOM ${dev.sbom_available ? 'yes' : 'no'}`],
    ['Time source', String(dev.ntp_source ?? '–')],
    ['Provenance', String(dev.provenance ?? '–')],
  ] : [];
  return (
    <View style={styles.cols} testID="tab-exposure-body">
      <View style={styles.col}>
        <Section title="Device passport" sub={reg.isLoading ? 'Loading…' : `${d.node.class} · criticality ${d.node.criticality}`}>
          {facts.map(([k, v]) => (
            <View key={k} style={styles.fact}><Text style={styles.factK}>{k}</Text><Text style={styles.factV}>{v}</Text></View>
          ))}
        </Section>
        <Section title="Connected to" sub="Topology edges in the fleet; tap one to move there">
          {(topo.data?.edges ?? []).length === 0 ? <Text style={styles.dim}>{topo.isLoading ? 'Loading…' : 'No recorded connections.'}</Text> : null}
          {(topo.data?.edges ?? []).slice(0, 20).map((e, i) => {
            const other = e.src === id ? e.dst : e.src;
            return (
              <Pressable key={`${e.edge_id}-${i}`} onPress={() => other.startsWith('DEV-') && goNode('DEV:' + other)} style={styles.row} accessibilityRole="link">
                <Text style={styles.mono}>{other}</Text>
                <Text style={styles.meta}>{`${e.kind} · ${e.label}${e.src === id ? ' (outbound)' : ' (inbound)'}`}</Text>
              </Pressable>
            );
          })}
        </Section>
      </View>
      <View style={styles.col}>
        <Section title="Why it is at risk" sub={ex.data ? `score ${ex.data.score.toFixed(1)} · likelihood ${(ex.data.likelihood * 100).toFixed(0)}% · impact ${(ex.data.impact * 100).toFixed(0)}%` : 'Loading…'}>
          {(ex.data?.factors ?? []).map((f) => (
            <View key={f.factor} style={styles.factor}>
              <View style={styles.inline}><Text style={styles.cell}>{f.why}</Text><Text style={styles.meta}>{`${(f.share * 100).toFixed(0)}%`}</Text></View>
              <View style={styles.barTrack}><View style={[styles.barFill, { width: `${Math.round(f.share * 100)}%` }]} /></View>
            </View>
          ))}
          {ex.data ? <Text style={styles.meta}>{ex.data.method}</Text> : null}
        </Section>
        <Section title="Fix first" sub="Fixes ranked by risk removed per unit cost (config/risk.toml)">
          {(rec.data?.fixes ?? []).slice(0, 6).map((f, i) => (
            <View key={i} style={styles.row}>
              <Text style={styles.cell}>{`${f.fix.replace(/_/g, ' ')}${f.is_upstream_chokepoint ? ' on upstream chokepoint ' + f.device_id : ''}`}</Text>
              <Text style={styles.meta}>{`−${f.risk_removed.toFixed(1)} risk`}</Text>
            </View>
          ))}
          {(rec.data?.vendor_remediations ?? []).slice(0, 4).map((v, i) => (
            <Text key={`${v.cve}-${v.category}-${i}`} style={styles.meta}>{`${v.cve}: ${v.category} — ${v.details.slice(0, 140)}`}</Text>
          ))}
        </Section>
        <Section title="Vulnerabilities" sub={reg.data ? `${reg.data.cves.length} CVEs from vendor advisories (CSAF), ${reg.data.cves.filter((c) => c.kev).length} known-exploited` : 'Loading…'}>
          {(reg.data?.cves ?? []).slice(0, 12).map((c, i) => (
            <View key={`${c.cve}-${c.advisory_id}-${i}`} style={styles.row}>
              <Text style={[styles.mono, c.kev && { color: theme.rag.crit }]}>{c.cve}</Text>
              <Text style={styles.meta}>{`CVSS ${c.cvss_v3_base ?? '–'} · ${c.advisory_id}${c.kev ? ' · KEV' : ''}${c.vex_status ? ' · ' + c.vex_status : ''}`}</Text>
            </View>
          ))}
        </Section>
        <Section title="If it fails: blast radius" sub={blast.data?.method ?? 'Loading…'}>
          {blast.data ? (
            <Text style={styles.cell}>{`${blast.data.essential_sites} essential sites downstream, ${blast.data.lost_immediately} lose power at once${blast.data.mw_lost_estimated != null ? `, about ${n(Math.round(blast.data.mw_lost_estimated))} MW` : ''}`}</Text>
          ) : null}
          {(blast.data?.timeline ?? []).slice(0, 8).map((t, i) => (
            <Text key={i} style={styles.meta}>{`after ${t.t_hours} h: ${t.name} (${t.sector}, ${t.kind})`}</Text>
          ))}
        </Section>
      </View>
    </View>
  );
}

function IsolateTab({ d }: { d: HierNode }) {
  const id = d.node.id.slice(4);
  return (
    <View testID="tab-isolate-body">
      <Section title="Isolate this device" sub="Preview first: what stops, what is affected, the substitutes and the cost. Step-up applies, and two-person approval from criticality 4.">
        <IsolatePanel id={id} />
      </Section>
    </View>
  );
}

export function NodeTabs({ d, user, tab, liveSeq }: { d: HierNode; user: User; tab?: TabKey; liveSeq: number; deviceMsgs: RtMessage[] }) {
  const isDev = d.node.level === 'device';
  const perms = new Set(user.permissions);
  const tabs: Array<{ key: TabKey; label: string; show: boolean }> = [
    { key: 'exposure', label: 'Passport and risk', show: isDev },
    { key: 'history', label: 'History', show: isDev && perms.has('telemetry:read') },
    { key: 'alerts', label: 'Alerts', show: perms.has('alert:read') },
    { key: 'attacks', label: 'Attacks', show: perms.has('cyberalert:read') },
    { key: 'teams', label: isDev ? 'Team to contact' : 'Teams', show: true },
    { key: 'maintenance', label: 'Maintenance', show: perms.has('task:read') },
    { key: 'risk', label: 'Risk', show: !isDev && perms.has('risk:read') },
    { key: 'isolate', label: 'Isolate', show: isDev },
  ];
  const visible = tabs.filter((t) => t.show);
  const cur = visible.find((t) => t.key === tab)?.key ?? visible[0]?.key;
  const setTab = (k: TabKey) => router.setParams({ tab: k });
  return (
    <View style={styles.tabs}>
      <View style={styles.tabBar} role="tablist">
        {visible.map((t) => (
          <Pressable key={t.key} onPress={() => setTab(t.key)} role="tab" aria-selected={cur === t.key} style={[styles.tab, cur === t.key && styles.tabOn]} testID={`node-tab-${t.key}`}>
            <Text style={[styles.tabLabel, cur === t.key && styles.tabLabelOn]}>{t.label}</Text>
          </Pressable>
        ))}
      </View>
      <View style={styles.tabBody}>
        {cur === 'alerts' ? <AlertsTab d={d} user={user} liveSeq={liveSeq} /> : null}
        {cur === 'attacks' ? <AttacksTab d={d} /> : null}
        {cur === 'teams' ? <TeamsTab d={d} /> : null}
        {cur === 'maintenance' ? <MaintenanceTab d={d} /> : null}
        {cur === 'risk' ? <RiskTab d={d} /> : null}
        {cur === 'exposure' ? <ExposureTab d={d} /> : null}
        {cur === 'history' ? <DeviceHistory deviceId={d.node.id.slice(4)} /> : null}
        {cur === 'isolate' ? <IsolateTab d={d} /> : null}
      </View>
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  tabs: { gap: 0 },
  tabBar: { flexDirection: 'row', flexWrap: 'wrap', gap: { xs: 14, xl: 24 }, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  tab: { paddingVertical: 10, borderBottomWidth: 2, borderBottomColor: 'transparent', marginBottom: -1 },
  tabOn: { borderBottomColor: theme.gold.base },
  tabLabel: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 15 },
  tabLabelOn: { color: theme.colors.text },
  tabBody: { paddingTop: 16 },
  section: { gap: 6, marginBottom: 20 },
  sectionHead: { gap: 2, paddingBottom: 6, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  h3: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 16 },
  dim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17, flexShrink: 1 },
  mono: { color: theme.gold.text, fontFamily: theme.font.mono, fontSize: 12 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14, flexShrink: 1 },
  cellStrong: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 14, flexShrink: 1 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingVertical: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule, flexWrap: 'wrap' },
  inline: { flexDirection: 'row', alignItems: 'center', gap: 8, flexWrap: 'wrap' },
  badge: { width: 64, fontFamily: theme.font.sansSemi, fontSize: 12, textTransform: 'capitalize' },
  score: { width: 48, fontFamily: theme.font.sansSemi, fontSize: 17, fontVariant: ['tabular-nums'] },
  btn: { paddingHorizontal: 10, paddingVertical: 6, borderWidth: 1, borderColor: theme.gold.deep, borderRadius: 2, minHeight: 32, justifyContent: 'center' },
  btnText: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  linkRow: { paddingVertical: 10 },
  link: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  card: { gap: 4, paddingVertical: 10, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  tag: { color: theme.colors.ink, backgroundColor: theme.gold.base, fontFamily: theme.font.sansMedium, fontSize: 11, paddingHorizontal: 6, paddingVertical: 1 },
  people: { flexDirection: 'row', flexWrap: 'wrap', gap: 16, paddingTop: 4 },
  person: { minWidth: 180, gap: 1 },
  cols: { flexDirection: { xs: 'column', xl: 'row' }, gap: 28 },
  col: { flex: 1, minWidth: 0 },
  fact: { flexDirection: 'row', gap: 12, paddingVertical: 5, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  factK: { width: 130, color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  factV: { flex: 1, color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13 },
  factor: { gap: 4, paddingVertical: 4 },
  barTrack: { height: 5, backgroundColor: theme.colors.well },
  barFill: { height: 5, backgroundColor: theme.gold.base },
}));
