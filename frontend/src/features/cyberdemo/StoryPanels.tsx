/**
 * Panels for the Live attack demo story: the device's live reading (healthy -> attacked), what the attacked device
 * powers or controls (impact), the response (isolate with its price, decoy twin, attacker profile, recover), and who
 * was alerted. Low text: numbers, colours and one line each.
 */
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Pressable, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import EChart from '../../components/charts/EChart';
import { storyApi, type Brief, type Reading } from '../../lib/api/cyberdemo';
import { isolationApi, type Isolation } from '../../lib/api/register';
import { istTime } from './explain';

const inr = (n: number | null | undefined) => (n == null ? '–' : `₹${Math.round(n).toLocaleString('en-IN')}`);
const errText = (e: unknown) =>
  String((e as { response?: { data?: { detail?: unknown } } }).response?.data?.detail ?? (e as Error)?.message ?? 'failed');

const METRIC_ORDER = ['mw', 'kwh', 'current_a', 'load_pct', 'kv', 'hz', 'cpu_pct'];
const METRIC_LABEL: Record<string, string> = { mw: 'Power (MW)', kwh: 'Energy (kWh)', current_a: 'Current (A)', load_pct: 'Load (%)', kv: 'Voltage (kV)',
  hz: 'Frequency (Hz)', cpu_pct: 'Controller CPU (%)' };
export const SECTOR = { health: { icon: '✚', label: 'Hospitals and clinics' }, water: { icon: '💧', label: 'Water pumping' },
  transport: { icon: '🚦', label: 'Transport' }, emergency: { icon: '🚨', label: 'Emergency services' }, telecom: { icon: '📡', label: 'Telecom' },
  cloud: { icon: '☁', label: 'Data centres' } } as Record<string, { icon: string; label: string }>;

/** The device's live reading: healthy before launch, and what the attack does to it. */
export function ReadingChart({ readings, launchedAt, name }: { readings: Reading[]; launchedAt: number | null; name: string }) {
  const { theme } = useUnistyles();
  const pts = readings.filter((r) => r[1]);
  const metric = METRIC_ORDER.find((m) => pts.some((r) => r[1]![m] != null));
  if (!metric) return <Text style={styles.meta}>{`Waiting for ${name}'s readings…`}</Text>;
  const data = pts.map((r) => [r[0] * 1000, r[1]![metric]]);
  const last = pts.length ? pts[pts.length - 1][1]![metric] : null;
  const first = pts.find((r) => !launchedAt || r[0] < launchedAt)?.[1]?.[metric] ?? null;
  const dropped = last != null && first != null && first > 0 && last < first * 0.5;
  const colour = dropped ? theme.rag.crit : theme.rag.ok;
  const option = {
    grid: { left: 44, right: 12, top: 14, bottom: 24 },
    xAxis: { type: 'time', axisLabel: { color: theme.colors.textDim, fontSize: 10 }, axisLine: { lineStyle: { color: theme.colors.rule } } },
    yAxis: { type: 'value', scale: true, axisLabel: { color: theme.colors.textDim, fontSize: 10 }, splitLine: { lineStyle: { color: theme.colors.rule } } },
    tooltip: { trigger: 'axis' },
    series: [{
      type: 'line', data, showSymbol: false, smooth: true, lineStyle: { color: colour, width: 2.5 }, areaStyle: { color: colour, opacity: 0.12 },
      markLine: launchedAt ? { symbol: 'none', label: { formatter: 'attack', color: theme.rag.warn }, lineStyle: { color: theme.rag.warn, type: 'dashed' },
        data: [{ xAxis: launchedAt * 1000 }] } : undefined,
    }],
    animation: false,
  };
  return (
    <View style={styles.box} testID="reading-chart">
      <View style={styles.rowBetween}>
        <Text style={styles.h4}>{`${name} · ${METRIC_LABEL[metric] ?? metric}`}</Text>
        <Text style={[styles.big, { color: colour }]}>{last != null ? `${Math.round(last * 100) / 100}` : '–'}</Text>
      </View>
      <EChart option={option} height={150} label={`${METRIC_LABEL[metric]} of ${name}`} />
      <Text style={[styles.metaSmall, { color: colour }]}>{dropped ? '▼ supply lost: the breakers are open' : launchedAt ? '● still supplying normally' : '● healthy: normal readings every few seconds'}</Text>
    </View>
  );
}

/** What the attacked device powers or controls (from the fleet topology): the real cost of losing it. */
export function ImpactPanel({ b, tripped, saved }: { b: Brief; tripped: boolean; saved: boolean }) {
  const { theme } = useUnistyles();
  const c = b.cascade;
  const sectors = Object.entries(c.by_sector).sort((a, b2) => b2[1] - a[1]);
  const zeroBackup = c.sites.filter((s) => (s.backup_hours ?? 99) <= 0).length;
  const state = tripped ? { t: 'POWER LOST', col: theme.rag.crit } : saved ? { t: 'PROTECTED', col: theme.rag.ok } : { t: 'AT RISK', col: theme.rag.warn };
  return (
    <View style={styles.box} testID="impact">
      <View style={styles.rowBetween}>
        <Text style={styles.h4}>{c.kind === 'substation' ? 'This substation powers' : 'What depends on it'}</Text>
        <View style={[styles.pill, { backgroundColor: state.col }]}><Text style={styles.pillText}>{state.t}</Text></View>
      </View>
      {sectors.length ? (
        <View style={styles.sectors}>
          {sectors.map(([k, n]) => (
            <View key={k} style={[styles.sector, { borderColor: tripped ? theme.rag.crit : theme.colors.rule }]}>
              <Text style={styles.sectorIcon}>{SECTOR[k]?.icon ?? '•'}</Text>
              <Text style={styles.sectorN}>{n}</Text>
              <Text style={styles.metaSmall} numberOfLines={1}>{SECTOR[k]?.label ?? k}</Text>
            </View>
          ))}
        </View>
      ) : <Text style={styles.meta}>{c.fed_by ? `Powered by substation ${c.fed_by.name ?? c.fed_by.id}.` : `Controls ${Object.values(c.downstream).reduce((a, x) => a + x, 0)} devices below it.`}</Text>}
      {c.feeders ? <Text style={styles.metaSmall}>{`${c.feeders} feeders · ${c.dts ?? 0} transformers${zeroBackup ? ` · ${zeroBackup} sites have NO backup power` : ''}`}</Text> : null}
    </View>
  );
}

/** Who was told, how and when (sentinel notifications for this device). */
export function ManagerPanel({ deviceId, since }: { deviceId: string; since: number | null }) {
  const { theme } = useUnistyles();
  const q = useQuery({ queryKey: ['story', 'notices', deviceId, since], queryFn: () => storyApi.notices(deviceId, since), refetchInterval: 5000 });
  const rows = q.data ?? [];
  const byWho = new Map<string, { channels: Set<string>; ts: number; tier: number }>();
  for (const n of rows) {
    const e = byWho.get(n.recipient) ?? { channels: new Set<string>(), ts: n.ts, tier: n.tier };
    e.channels.add(n.channel);
    e.ts = Math.min(e.ts, n.ts);
    byWho.set(n.recipient, e);
  }
  return (
    <View style={styles.box} testID="manager">
      <Text style={styles.h4}>📣 Alert sent to</Text>
      {!rows.length ? <Text style={styles.meta}>{q.isPending ? '…' : 'Nobody yet: alerts go out the moment Karñ flags the device.'}</Text> : null}
      {[...byWho.entries()].slice(0, 3).map(([who, e]) => (
        <View key={who} style={styles.notice}>
          <Text style={[styles.cell, { color: theme.colors.text }]}>{who}</Text>
          <Text style={styles.metaSmall}>{`${istTime(e.ts)} · tier ${e.tier} · ${[...e.channels].map((c) => ({ ws: 'screen', push: 'app', email: 'email', sms: 'SMS' } as Record<string, string>)[c] ?? c).join(' + ')}`}</Text>
        </View>
      ))}
      {rows.length ? <Text style={styles.metaSmall}>Screen and app alerts are live; email and SMS are drafted, not sent, in the demo.</Text> : null}
    </View>
  );
}

/** Isolate (one officer in the demo) -> deploy a decoy twin -> see the attacker -> recover. */
export function RespondPanel({ b, iso, recommended, onChanged }: { b: Brief; iso?: Isolation; recommended?: string; onChanged: () => void }) {
  const { theme } = useUnistyles();
  const qc = useQueryClient();
  const levels = Object.keys(b.isolation_levels);
  const [level, setLevel] = useState<string>(recommended && levels.includes(recommended) ? recommended : levels.includes('L3') ? 'L3' : levels[0]);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const active = iso?.state === 'active';
  const pending = iso?.state === 'pending_approval';
  const decoy = useQuery({ queryKey: ['story', 'decoy', b.device.id], queryFn: () => storyApi.decoy(b.device.id), refetchInterval: active ? 3000 : 15000 });
  const lv = b.isolation_levels[level];
  const un = b.unstopped;
  const max = Math.max(lv?.total_inr ?? 0, un.total_inr, 1);
  const run = async (fn: () => Promise<string>) => {
    setBusy(true);
    setMsg(null);
    try { setMsg(await fn()); onChanged(); void qc.invalidateQueries({ queryKey: ['story'] }); } catch (e) { setMsg(`Failed: ${errText(e)}`); } finally { setBusy(false); }
  };
  const isolate = () => run(async () => {
    const r = await isolationApi.request({ device_id: b.device.id, level, reason: `Live demo: attack on ${b.device.name ?? b.device.id}` });
    return r.state === 'active' ? `Isolated at ${level}.` : 'Requested.';
  });
  const deploy = () => run(async () => { const d = await storyApi.deployDecoy(b.device.id); return `Decoy twin live at ${d.host}:${d.port} (${d.protocol}).`; });
  const recover = () => run(async () => {
    await storyApi.removeDecoy(b.device.id).catch(() => undefined);
    await isolationApi.siteReport(iso!.id, { cause: 'attack_confirmed', verified_clean: true,
      findings: 'Crew on site restored the device configuration from the signed backup and changed the vendor account password.',
      actions_taken: 'Configuration restored; vendor VPN account disabled; device re-checked against its firmware baseline.' });
    return 'Field crew reported it clean: back in service, decoy taken down.';
  });
  const d = decoy.data;
  const prof = d?.profile;
  return (
    <View style={{ gap: 10 }} testID="respond-panel">
      {!active && !pending ? (
        <View style={styles.box}>
          <View style={styles.levels}>
            {levels.map((k) => (
              <Pressable key={k} onPress={() => setLevel(k)} style={[styles.level, level === k && styles.levelOn]} testID={`level-${k}`}>
                <Text style={styles.levelKey}>{`${k}${recommended === k ? ' ★' : ''}`}</Text>
                <Text style={styles.metaSmall} numberOfLines={1}>{b.isolation_levels[k].name}</Text>
              </Pressable>
            ))}
          </View>
          <Bar label={`Isolate (${lv?.name ?? level})`} value={lv?.total_inr ?? 0} max={max} color={theme.rag.ok} />
          <Bar label="Do nothing" value={un.total_inr} max={max} color={theme.rag.crit} />
          <Pressable onPress={isolate} disabled={busy} style={[styles.btnIso, busy && { opacity: 0.5 }]} testID="isolate">
            <Text style={styles.btnIsoText}>{busy ? 'Isolating…' : `🛡 Isolate ${b.device.name ?? ''}`}</Text>
          </Pressable>
          <Text style={styles.metaSmall}>{`Over ${un.horizon_h} h, planning rates. ${b.substitute.items.length ? `Stands in: ${b.substitute.items[0].name ?? b.substitute.items[0].device_id}.` : ''}`}</Text>
        </View>
      ) : null}
      {active ? (
        <View style={[styles.box, { borderColor: theme.rag.ok }]}>
          <View style={styles.rowBetween}>
            <Text style={[styles.h4, { color: theme.rag.ok }]}>{`🛡 Isolated at ${iso!.level}`}</Text>
            <Text style={styles.metaSmall}>{`by ${iso!.requested_by} · ${iso!.ts_active ? istTime(iso!.ts_active) : ''}`}</Text>
          </View>
          {!d?.deployed ? (
            <Pressable onPress={deploy} disabled={busy} style={[styles.btnDecoy, busy && { opacity: 0.5 }]} testID="deploy-decoy">
              <Text style={styles.btnDecoyText}>🪤 Deploy decoy twin (divert the hacker)</Text>
            </Pressable>
          ) : (
            <View style={styles.decoy} testID="decoy">
              <Text style={[styles.cell, { color: theme.formFill.demo }]}>{`🪤 Decoy twin live · ${d.host}:${d.port} · ${d.protocol?.toUpperCase()}`}</Text>
              <Text style={styles.metaSmall}>{`Looks like: ${d.persona?.vendor ?? ''} ${d.persona?.class ?? ''} "${d.persona?.name ?? ''}"`}</Text>
              <Text style={styles.h4}>🕵 Hacker captured by the decoy</Text>
              {prof && prof.touches ? (
                <View style={{ gap: 3 }} testID="attacker-profile">
                  <Fact k="Source address" v={prof.sources.join(', ')} />
                  <Fact k="Protocol" v={prof.protocols.join(', ').toUpperCase()} />
                  <Fact k="Commands caught" v={`${prof.command_count} · ${prof.commands.slice(-1)[0] ?? ''}`} />
                  <Fact k="Techniques" v={prof.techniques.join(', ')} />
                  <Fact k="Seen" v={`${prof.first ? istTime(prof.first) : ''} → ${prof.last ? istTime(prof.last) : ''}`} />
                </View>
              ) : <Text style={styles.meta}>Waiting for the attacker to reach the decoy…</Text>}
            </View>
          )}
          <Pressable onPress={recover} disabled={busy} style={styles.btnSmall} testID="site-report-release">
            <Text style={styles.btnSmallText}>✓ Recover: crew cleaned it → back in service</Text>
          </Pressable>
        </View>
      ) : null}
      {pending ? <Text style={styles.meta}>Waiting for a second officer.</Text> : null}
      {msg ? <Text style={[styles.metaSmall, { color: msg.startsWith('Failed') ? theme.rag.crit : theme.rag.ok }]}>{msg}</Text> : null}
    </View>
  );
}

function Fact({ k, v }: { k: string; v: string }) {
  return (
    <View style={styles.fact}>
      <Text style={styles.factK}>{k}</Text>
      <Text style={styles.factV} numberOfLines={1}>{v || '–'}</Text>
    </View>
  );
}

function Bar({ label, value, max, color }: { label: string; value: number; max: number; color: string }) {
  return (
    <View style={{ gap: 2 }}>
      <View style={styles.rowBetween}><Text style={styles.meta}>{label}</Text><Text style={[styles.money, { color }]}>{inr(value)}</Text></View>
      <View style={styles.track}><View style={{ height: 8, width: `${Math.max(1.5, (100 * value) / max)}%`, backgroundColor: color, borderRadius: 4 }} /></View>
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  box: { gap: 8, padding: 12, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 8 },
  h4: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 14 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  metaSmall: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11, lineHeight: 15 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13, lineHeight: 18 },
  big: { fontFamily: theme.font.sansSemi, fontSize: 22 },
  rowBetween: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', gap: 8 },
  pill: { paddingHorizontal: 9, paddingVertical: 4, borderRadius: 10 },
  pillText: { color: '#000000', fontFamily: theme.font.sansSemi, fontSize: 11, letterSpacing: 0.5 },
  sectors: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  sector: { minWidth: 92, flex: 1, alignItems: 'center', padding: 8, gap: 1, borderWidth: 1.5, borderRadius: 8 },
  sectorIcon: { fontSize: 20 },
  sectorN: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 22 },
  notice: { gap: 1, paddingVertical: 4, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  levels: { flexDirection: 'row', gap: 6 },
  level: { flex: 1, minWidth: 0, padding: 6, gap: 1, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 6, alignItems: 'center' },
  levelOn: { borderColor: theme.rag.ok, backgroundColor: theme.colors.well },
  levelKey: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 13 },
  money: { fontFamily: theme.font.sansSemi, fontSize: 15 },
  track: { height: 8, backgroundColor: theme.colors.rule, borderRadius: 4, overflow: 'hidden' },
  btnIso: { minHeight: 48, justifyContent: 'center', alignItems: 'center', borderRadius: 8, backgroundColor: theme.rag.ok },
  btnIsoText: { color: '#000000', fontFamily: theme.font.sansSemi, fontSize: 16 },
  btnDecoy: { minHeight: 44, justifyContent: 'center', alignItems: 'center', borderRadius: 8, backgroundColor: theme.formFill.demo },
  btnDecoyText: { color: '#000000', fontFamily: theme.font.sansSemi, fontSize: 14 },
  decoy: { gap: 5, padding: 10, borderWidth: 1, borderColor: theme.formFill.demo, borderRadius: 8 },
  fact: { flexDirection: 'row', gap: 8 },
  factK: { width: 110, color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 11.5 },
  factV: { flex: 1, color: theme.colors.text, fontFamily: theme.font.mono, fontSize: 11.5 },
  btnSmall: { minHeight: 34, paddingHorizontal: 10, justifyContent: 'center', alignItems: 'center', borderRadius: 6, borderWidth: 1,
    borderColor: theme.colors.rule, backgroundColor: theme.colors.well, alignSelf: 'flex-start' },
  btnSmallText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
}));
