/**
 * Command: what needs a decision now, across the four target domains and the grid.
 * Every number comes from a live grouping endpoint and links to the list behind it. The CERT-In clock rail is the
 * one bold element; everything else stays quiet.
 */
import { useQuery } from '@tanstack/react-query';
import { router } from 'expo-router';
import { useEffect, useMemo, useState } from 'react';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { commandApi, type Campaign, type FailureGroup, type Incident } from '../../lib/api/command';
import { isolationApi } from '../../lib/api/register';
import type { User } from '../../lib/api/types';
import { TARGETS, domainParam, targetInfo, useTarget, type Target } from '../../stores/target';
import { MapPanel } from '../wall/MapPanel';
import { usePulse } from '../wall/queries';
import { lastPoint, pctInBand } from '../wall/frequency';

const PRIO_RANK: Record<string, number> = { P1: 1, P2: 2, P3: 3, P4: 4 };
const SEV_RANK: Record<string, number> = { critical: 1, high: 2, medium: 3, low: 4, info: 5 };
const CLASS_LABEL: Record<string, string> = {
  injection_command: 'Command injection', tamper_fdi: 'Data / setpoint tampering', dos_ddos: 'Denial of service',
  mitm_spoof: 'Spoofing / man-in-the-middle', recon_scan: 'Reconnaissance', brute_force: 'Credential attack',
  botnet: 'Botnet', malware_backdoor_c2: 'Malware / command and control', ransomware: 'Ransomware',
  novel_attack: 'Unknown pattern (not in training)', data_exfil: 'Data exfiltration', protocol_abuse: 'Protocol abuse',
  other_attack: 'Phishing / defacement',
};
const n = (x: number | null | undefined) => (x == null ? '–' : x.toLocaleString('en-IN'));
const ago = (ts: number, now: number) => {
  const s = Math.max(0, now - ts);
  return s < 3600 ? `${Math.round(s / 60)} min` : s < 86400 ? `${(s / 3600).toFixed(1)} h` : `${Math.round(s / 86400)} d`;
};
const left = (s: number) => {
  const a = Math.abs(s);
  const h = Math.floor(a / 3600);
  const m = Math.floor((a % 3600) / 60);
  return `${h} h ${m.toString().padStart(2, '0')} m`;
};

function useNow(ms = 1000) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now() / 1000), ms);
    return () => clearInterval(id);
  }, [ms]);
  return now;
}

const IST = new Intl.DateTimeFormat('en-IN', { timeZone: 'Asia/Kolkata', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false });

/** Header: title, scope, a compact grid pulse and the time in India. */
function Header({ user }: { user: User }) {
  const now = useNow(15_000);
  const scope = user.scope.level === 'national' ? 'All India' : `${user.scope.level === 'region' ? 'Region' : 'State'} ${user.scope.code}`;
  return (
    <View style={styles.header}>
      <View style={{ gap: 2, flexShrink: 1 }}>
        <Text style={styles.h1} role="heading" aria-level={1}>Command</Text>
        <Text style={styles.dim}>{`${scope}. What needs a decision now across traffic systems, water, smart metering, city portals and the power grid under them.`}</Text>
      </View>
      <View style={styles.provBox} accessibilityLabel="What these numbers are">
        <Text style={styles.clock}>{`Updated ${IST.format(new Date(now * 1000))} IST`}</Text>
        <Text style={styles.provText}>Simulated devices placed on real sites; attacks are real recorded attack data replayed on them. Not a live utility feed.</Text>
      </View>
    </View>
  );
}

type Posture = { word: string; tone: 'crit' | 'warn' | 'ok' | 'none'; why: string };

/** Graded posture, from the live groupings. "Needs you" = an active P1/P2 campaign with unacknowledged alerts;
 * an active campaign that is acknowledged is "being handled"; older open campaigns are under investigation. */
function postureOf(c: Campaign[] | undefined, f: FailureGroup[] | undefined, now: number, activeS: number): Posture {
  if (!c || !f) return { word: 'Unavailable', tone: 'none', why: 'service not answering' };
  const live = c.filter((x) => (x.worst === 'P1' || x.worst === 'P2') && now - x.last_seen < activeS);
  if (live.some((x) => x.unacked > 0)) return { word: 'Attack: needs you', tone: 'crit', why: 'active attack with unacknowledged alerts' };
  if (live.length) return { word: 'Attack being handled', tone: 'warn', why: 'active attack, all alerts acknowledged' };
  if (f.some((x) => x.worst === 'critical')) return { word: 'Degraded', tone: 'warn', why: 'critical system failures open' };
  if (c.length) return { word: 'Investigating', tone: 'warn', why: 'attack campaigns open, none active now' };
  if (f.length) return { word: 'Watch', tone: 'warn', why: 'failure clusters open' };
  return { word: 'Steady', tone: 'ok', why: 'nothing open' };
}

function Stat({ v, label, tone }: { v: number | undefined; label: string; tone?: string }) {
  return (
    <View style={styles.stat}>
      <Text style={[styles.statV, tone ? { color: tone } : null]}>{v == null ? '–' : v.toLocaleString('en-IN')}</Text>
      <Text style={styles.statL}>{label}</Text>
    </View>
  );
}

/** One column per target: posture, the numbers behind it, and the one next step that matters most. */
function PostureRow({ campaigns, failures, kevByDomain, now, activeS }: {
  campaigns?: Campaign[]; failures?: FailureGroup[]; kevByDomain?: Record<string, number>; now: number; activeS: number;
}) {
  const { theme } = useUnistyles();
  const target = useTarget((s) => s.target);
  const setTarget = useTarget((s) => s.setTarget);
  const order: Exclude<Target, 'all'>[] = ['its', 'water', 'ami', 'muni', 'grid'];
  const tone = { crit: theme.rag.crit, warn: theme.rag.warn, ok: theme.rag.ok, none: theme.rag.none };
  return (
    <View style={styles.posture} accessibilityLabel="Posture by target">
      {order.map((k) => {
        const c = campaigns?.filter((x) => x.domain === k);
        const f = failures?.filter((x) => x.domain === k);
        const p = postureOf(c, f, now, activeS);
        const live = (c ?? []).filter((x) => now - x.last_seen < activeS);
        const unacked = live.reduce((a, x) => a + x.unacked, 0);
        const openC = c?.length ?? 0;
        const openUnacked = (c ?? []).reduce((a, x) => a + x.unacked, 0);
        // devices in every open campaign (active or quiet), so an "Investigating" card is never all zeros
        const devices = (c ?? []).reduce((a, x) => a + x.devices, 0);
        const crit = (f ?? []).filter((x) => x.worst === 'critical').reduce((a, x) => a + x.alerts, 0);
        const kev = kevByDomain?.[k] ?? 0;
        const info = TARGETS.find((x) => x.key === k)!;
        const on = target === k;
        const n = (x: number) => x.toLocaleString('en-IN');
        const next = unacked > 0
          ? { label: `Acknowledge ${n(unacked)} attack alert${unacked === 1 ? '' : 's'}`, go: () => { setTarget(k); router.navigate('/respond'); } }
          : crit > 0
            ? { label: `Triage ${n(crit)} critical failure${crit === 1 ? '' : 's'}`, go: () => { setTarget(k); router.navigate('/respond'); } }
            : openC > 0
              ? { label: `Review ${n(openC)} open campaign${openC === 1 ? '' : 's'}${openUnacked ? ` (${n(openUnacked)} unacknowledged)` : ''}`,
                  go: () => { setTarget(k); router.navigate('/respond'); } }
              : kev > 0
                ? { label: `Patch ${n(kev)} known-exploited exposures`, go: () => router.navigate('/vulns') }
                : k === 'grid' || k === 'ami'
                  ? { label: 'See it on the grid', go: () => router.navigate('/grid') }
                  : { label: `See ${info.short} assets`, go: () => { setTarget(k); router.navigate('/register'); } };
        return (
          <View key={k} style={[styles.postureCol, on && styles.postureOn]} testID={`posture-${k}`}>
            <Pressable onPress={() => setTarget(on ? 'all' : k)} accessibilityRole="button" aria-pressed={on}
              accessibilityLabel={`Focus the app on ${info.label}`} style={{ gap: 4 }}>
            <View style={[styles.hueRule, { backgroundColor: info.hue }]} />
            <Text style={styles.targetName}>{info.plain}</Text>
            <Text style={styles.statL}>{info.about}</Text>
            <Text style={[styles.postureWord, { color: tone[p.tone] }]}>{p.word}</Text>
            <View style={styles.stats}>
              <Stat v={c ? live.length : undefined} label="active now" tone={live.length ? theme.rag.crit : undefined} />
              <Stat v={c ? openC : undefined} label="open campaigns" tone={openC && !live.length ? theme.rag.warn : undefined} />
              <Stat v={c ? openUnacked : undefined} label="unacknowledged" tone={openUnacked ? theme.rag.crit : undefined} />
              <Stat v={c ? devices : undefined} label="devices hit" />
              <Stat v={f ? crit : undefined} label="critical failures" tone={crit ? theme.rag.warn : undefined} />
              <Stat v={kevByDomain ? kev : undefined} label="KEV exposures" />
            </View>
            </Pressable>
            <Pressable onPress={next.go} style={styles.nextBtn} accessibilityRole="button" testID={`posture-next-${k}`}>
              <Text style={styles.nextText}>{`${next.label} →`}</Text>
            </Pressable>
          </View>
        );
      })}
    </View>
  );
}

/** The CERT-In clock rail: each reportable incident's 6-hour window as a gold bar filling toward the deadline.
 * Each row opens its report. */
function ClockRail({ incidents, now }: { incidents?: Incident[]; now: number }) {
  const { theme } = useUnistyles();
  const due = (incidents ?? []).filter((i) => i.is_reportable && !i.certin_reported_at && i.certin_due_at)
    .sort((a, b) => (a.certin_due_at ?? 0) - (b.certin_due_at ?? 0));
  const overdue = due.filter((i) => (i.certin_due_at ?? 0) < now).length;
  const shown = [...due.filter((i) => (i.certin_due_at ?? 0) >= now), ...due.filter((i) => (i.certin_due_at ?? 0) < now)].slice(0, 7);
  const open = (id?: string) => router.push({ pathname: '/certin', params: id ? { incident: id } : {} });
  return (
    <View style={styles.block} testID="certin-rail">
      <View style={styles.blockHead}>
        <View style={styles.headLine}>
          <Text style={styles.h2}>CERT-In reports due</Text>
          <Pressable onPress={() => open()} accessibilityRole="link" testID="certin-open-all">
            <Text style={styles.link}>Open reports →</Text>
          </Pressable>
        </View>
        <Text style={styles.dim}>{incidents ? `${due.length} to file, ${overdue} overdue. Tap one to fill and file its report.` : 'Incidents unavailable'}</Text>
      </View>
      {incidents && due.length === 0 ? <Text style={styles.dim}>No reportable incident is waiting. New ones appear here with a 6-hour clock.</Text> : null}
      {shown.map((i) => {
        const rem = (i.certin_due_at ?? 0) - now;
        const window = (i.certin_due_at ?? 0) - (i.noticed_at ?? i.detected_at);
        const frac = window > 0 ? Math.min(1, Math.max(0, 1 - rem / window)) : 1;
        const late = rem < 0;
        return (
          <Pressable key={i.id} style={styles.clockRow} onPress={() => open(i.id)} accessibilityRole="link" testID="certin-row">
            <View style={styles.clockTop}>
              <Text style={styles.cell} numberOfLines={1}>{i.title}</Text>
              <Text style={[styles.clockLeft, late && { color: theme.rag.crit }]}>{late ? `${left(rem)} overdue` : `${left(rem)} left`}</Text>
            </View>
            <View style={styles.track}>
              <View style={[styles.fill, { width: `${frac * 100}%`, backgroundColor: late ? theme.rag.crit : frac > 0.66 ? theme.gold.base : theme.gold.deep }]} />
            </View>
            <Text style={styles.meta}>
              <Text style={styles.mono}>{i.id}</Text>
              {`  category ${i.certin_category ?? '–'}, ${i.sldc_code ?? i.region ?? ''}${i.is_sabotage ? ', sabotage: 24 h CSIRT-Power clock' : ''}  ·  open report →`}
            </Text>
          </Pressable>
        );
      })}
    </View>
  );
}

function WaitingOnYou({ campaigns }: { campaigns?: Campaign[] }) {
  const iso = useQuery({ queryKey: ['isolation', 'pending'], queryFn: () => isolationApi.list('pending_approval'), refetchInterval: 15_000 });
  const props = useQuery({ queryKey: ['judge', 'proposals'], queryFn: commandApi.proposals, refetchInterval: 30_000 });
  const unacked = (campaigns ?? []).filter((c) => c.worst === 'P1' && c.unacked > 0);
  const rows: Array<{ k: string; text: string; go: () => void }> = [
    ...(iso.data ?? []).slice(0, 3).map((r) => ({ k: r.id, text: `Approve isolation ${r.level} of ${r.device_id} (requested by ${r.requested_by})`, go: () => router.navigate('/register') })),
    ...unacked.slice(0, 3).map((c) => ({ k: c.domain + c.canonical_class, text: `Acknowledge ${CLASS_LABEL[c.canonical_class] ?? c.canonical_class} on ${targetInfo(c.domain as Target).label}: ${c.unacked} alerts`, go: () => { useTarget.getState().setTarget(c.domain as Target); router.navigate('/respond'); } })),
  ];
  const nProps = props.data?.length ?? 0;
  return (
    <View style={styles.block} testID="waiting">
      <View style={styles.blockHead}>
        <Text style={styles.h2}>Waiting on you</Text>
        <Text style={styles.dim}>{`${(iso.data ?? []).length} approvals, ${unacked.length} unacknowledged P1 campaigns, ${nProps} test proposals`}</Text>
      </View>
      {rows.length === 0 && nProps === 0 ? <Text style={styles.dim}>Nothing is waiting for a decision.</Text> : null}
      {rows.map((r) => (
        <Pressable key={r.k} onPress={r.go} style={styles.waitRow} accessibilityRole="button">
          <Text style={styles.cell}>{r.text}</Text>
        </Pressable>
      ))}
      {nProps ? (
        <Pressable onPress={() => router.navigate('/judge')} style={styles.waitRow} accessibilityRole="button">
          <Text style={styles.cell}>{`Review ${nProps} fixes proposed by the Red/Blue/Judge tests`}</Text>
        </Pressable>
      ) : null}
    </View>
  );
}

function Campaigns({ data, now }: { data?: Campaign[]; now: number }) {
  const { theme } = useUnistyles();
  return (
    <View style={styles.block} testID="campaigns">
      <View style={styles.blockHead}>
        <Text style={styles.h2}>Attack campaigns</Text>
        <Text style={styles.dim}>open detections grouped by target and attack type</Text>
      </View>
      {data && data.length === 0 ? <Text style={styles.dim}>No attack is open in this scope.</Text> : null}
      {(data ?? []).slice(0, 8).map((c) => (
        <Pressable key={c.domain + c.canonical_class} style={styles.tRow} accessibilityRole="button"
          onPress={() => { useTarget.getState().setTarget(c.domain as Target); router.navigate('/respond'); }}>
          <Text style={[styles.prio, { color: c.worst === 'P1' ? theme.rag.crit : c.worst === 'P2' ? theme.rag.warn : theme.colors.textDim }]}>{c.worst}</Text>
          <View style={{ flex: 1, gap: 2 }}>
            <Text style={styles.cell}>{`${CLASS_LABEL[c.canonical_class] ?? c.canonical_class} on ${targetInfo(c.domain as Target).label}`}</Text>
            <Text style={styles.meta}>{`${n(c.devices)} devices in ${c.areas} area${c.areas === 1 ? '' : 's'} (${c.area_codes.slice(0, 6).join(', ')}${c.areas > 6 ? '…' : ''}), first seen ${ago(c.first_seen, now)} ago${c.techniques.length ? ', ATT&CK ' + c.techniques.slice(0, 2).join(' ') : ''}`}</Text>
          </View>
          <Text style={styles.num}>{n(c.alerts)}</Text>
        </Pressable>
      ))}
    </View>
  );
}

function Failures({ data, now }: { data?: FailureGroup[]; now: number }) {
  const { theme } = useUnistyles();
  const color = (w: string) => (w === 'critical' ? theme.rag.crit : w === 'high' ? theme.rag.warn : theme.colors.textDim);
  return (
    <View style={styles.block} testID="failures">
      <View style={styles.blockHead}>
        <Text style={styles.h2}>System failures</Text>
        <Text style={styles.dim}>open alerts grouped by rule and target</Text>
      </View>
      {data && data.length === 0 ? <Text style={styles.dim}>No failure is open in this scope.</Text> : null}
      {[...(data ?? [])].sort((a, b) => SEV_RANK[a.worst] - SEV_RANK[b.worst] || b.sla_breached - a.sla_breached).slice(0, 8).map((g) => (
        <Pressable key={g.rule + g.domain} style={styles.tRow} accessibilityRole="button"
          onPress={() => { useTarget.getState().setTarget(g.domain as Target); router.navigate('/respond'); }}>
          <Text style={[styles.prio, { color: color(g.worst) }]}>{g.worst === 'critical' ? 'Crit' : g.worst === 'high' ? 'High' : 'Med'}</Text>
          <View style={{ flex: 1, gap: 2 }}>
            <Text style={styles.cell}>{`${g.title} (${targetInfo(g.domain as Target).short})`}</Text>
            <Text style={styles.meta}>{`${g.areas} areas, oldest ${ago(g.oldest, now)}, ${n(g.sla_breached)} past SLA, ${n(g.dispatched)} crews dispatched`}</Text>
          </View>
          <Text style={styles.num}>{n(g.alerts)}</Text>
        </Pressable>
      ))}
    </View>
  );
}

function KevPanel() {
  const q = useQuery({ queryKey: ['exposure', 'kev'], queryFn: commandApi.kev, staleTime: 10 * 60_000 });
  return (
    <View style={styles.block} testID="kev">
      <View style={styles.blockHead}>
        <Text style={styles.h2}>Patch first: known-exploited CVEs on our devices</Text>
        <Text style={styles.dim}>{q.data ? `CISA KEV as of ${q.data.as_of}, matched through vendor advisories` : q.isError ? 'Exposure unavailable' : 'Matching…'}</Text>
      </View>
      {(q.data?.items ?? []).slice(0, 6).map((k) => (
        <Pressable key={k.cve} style={styles.tRow} onPress={() => router.navigate('/register')} accessibilityRole="button">
          <Text style={[styles.mono, { width: 130 }]}>{k.cve}</Text>
          <View style={{ flex: 1, gap: 2 }}>
            <Text style={styles.cell} numberOfLines={1}>{`${k.vendor_project} ${k.product}`}</Text>
            <Text style={styles.meta}>{`${Object.entries(k.by_domain).map(([d, v]) => `${targetInfo(d as Target).short} ${v}`).join(', ')}; in KEV since ${k.date_added}${k.known_ransomware_campaign_use === 'Known' ? '; used by ransomware' : ''}`}</Text>
          </View>
          <Text style={styles.num}>{n(k.devices)}</Text>
        </Pressable>
      ))}
    </View>
  );
}

export function CommandScreen({ user }: { user: User }) {
  const target = useTarget((s) => s.target);
  const dom = domainParam(target);
  const now = useNow(1000);
  const camp = useQuery({ queryKey: ['command', 'campaigns'], queryFn: () => commandApi.campaigns(), refetchInterval: 15_000 });
  const fail = useQuery({ queryKey: ['command', 'failures'], queryFn: () => commandApi.failures(), refetchInterval: 20_000 });
  const inc = useQuery({ queryKey: ['command', 'incidents'], queryFn: commandApi.incidents, refetchInterval: 30_000 });
  const kev = useQuery({ queryKey: ['exposure', 'kev'], queryFn: commandApi.kev, staleTime: 10 * 60_000 });
  const campaigns = camp.data?.campaigns.filter((c) => !dom || c.domain === dom);
  const failures = fail.data?.filter((g) => !dom || g.domain === dom);
  const kevByDomain = useMemo(() => {
    if (!kev.data) return undefined;
    const o: Record<string, number> = {};
    for (const k of kev.data.items) for (const [d, v] of Object.entries(k.by_domain)) o[d] = (o[d] ?? 0) + v;
    return o;
  }, [kev.data]);
  // map: devices in the open campaigns (attack) and the critical/high failure clusters
  const ids = useMemo(() => {
    const a = (campaigns ?? []).flatMap((c) => c.sample_devices.slice(0, 25).map((d) => [d, 'attack', c] as const));
    const f = (failures ?? []).filter((g) => g.worst === 'critical' || g.worst === 'high').flatMap((g) => g.sample_devices.slice(0, 15).map((d) => [d, 'failure', g] as const));
    return [...a, ...f];
  }, [campaigns, failures]);
  const loc = useQuery({
    queryKey: ['command', 'locate', ids.map((x) => x[0]).join(',')],
    queryFn: () => commandApi.locate([...new Set(ids.map((x) => x[0]))]),
    enabled: ids.length > 0,
    staleTime: 60_000,
  });
  const { theme } = useUnistyles();
  const activity = useMemo(() => {
    const where = new Map((loc.data ?? []).map((d) => [d.device_id, d]));
    return ids.flatMap(([id, kind, src]) => {
      const d = where.get(id);
      if (!d || d.lon == null) return [];
      const label = kind === 'attack'
        ? `${CLASS_LABEL[(src as Campaign).canonical_class] ?? (src as Campaign).canonical_class} (${(src as Campaign).worst})`
        : (src as FailureGroup).title;
      return [{ device_id: id, lon: d.lon, lat: d.lat, kind, label, color: kind === 'attack' ? theme.rag.crit : theme.rag.warn }];
    });
  }, [ids, loc.data, theme.rag.crit, theme.rag.warn]);

  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="wall">
      <Header user={user} />
      <PostureRow campaigns={camp.isError ? undefined : camp.data?.campaigns} failures={fail.isError ? undefined : fail.data} kevByDomain={kevByDomain} now={now}
        activeS={camp.data?.active_window_s ?? 0} />
      <View style={styles.split}>
        <View style={styles.mapCol}>
          <MapPanel scope={user.scope} activity={activity}
            title={target === 'all' ? 'Where it is happening' : `Where it is happening: ${targetInfo(target).label}`} />
          <Text style={styles.dim}>Red: devices in open attack campaigns. Orange: devices in critical or high failure clusters. Faint: the target's real sites.</Text>
        </View>
        <View style={styles.sideCol}>
          <ClockRail incidents={inc.isError ? undefined : inc.data} now={now} />
          <WaitingOnYou campaigns={camp.data?.campaigns} />
        </View>
      </View>
      <View style={styles.split}>
        <View style={styles.half}><Campaigns data={campaigns} now={now} /></View>
        <View style={styles.half}><Failures data={failures} now={now} /></View>
      </View>
      <KevPanel />
      {camp.data?.shadow_open ? (
        <Text style={styles.dim}>{`${n(camp.data.shadow_open)} further ML detections are held in shadow because the model is below its accuracy gate; see Assurance.`}</Text>
      ) : null}
    </ScrollView>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 16, xl: 28 }, paddingVertical: { xs: 16, xl: 24 }, gap: { xs: 20, xl: 28 } },
  header: { flexDirection: { xs: 'column', xl: 'row' }, justifyContent: 'space-between', alignItems: { xs: 'flex-start', xl: 'flex-end' }, gap: 12 },
  headRight: { flexDirection: 'row', alignItems: 'flex-end', gap: 28 },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 28, xl: 44 }, letterSpacing: -0.5 },
  h2: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 17 },
  dim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  mono: { color: theme.gold.text, fontFamily: theme.font.mono, fontSize: 12 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14, flexShrink: 1 },
  num: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 17, fontVariant: ['tabular-nums'], minWidth: 64, textAlign: 'right' },
  pulse: { alignItems: 'flex-end' },
  hz: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 28, fontVariant: ['tabular-nums'] },
  clock: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 15, fontVariant: ['tabular-nums'], paddingBottom: 4 },
  provBox: { maxWidth: 380, alignItems: { xs: 'flex-start', xl: 'flex-end' }, gap: 2 },
  provText: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17, textAlign: { xs: 'left', xl: 'right' } },
  posture: { flexDirection: { xs: 'column', md: 'row' }, borderTopWidth: 1, borderBottomWidth: 1, borderColor: theme.colors.rule },
  postureCol: { flex: 1, paddingVertical: 16, paddingHorizontal: 16, gap: 4, borderRightWidth: { xs: 0, md: 1 }, borderBottomWidth: { xs: 1, md: 0 }, borderColor: theme.colors.rule },
  postureOn: { backgroundColor: theme.colors.well },
  hueRule: { width: 24, height: 3, marginBottom: 6 },
  targetName: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 13 },
  postureWord: { fontFamily: theme.font.sansSemi, fontSize: { xs: 18, xl: 20 }, marginBottom: 6 },
  stats: { flexDirection: 'row', flexWrap: 'wrap', columnGap: 14, rowGap: 6 },
  stat: { minWidth: 72 },
  statV: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 20, fontVariant: ['tabular-nums'] },
  statL: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11 },
  nextBtn: { marginTop: 10, paddingVertical: 7, paddingHorizontal: 10, borderWidth: 1, borderColor: theme.gold.deep, alignSelf: 'flex-start' },
  nextText: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  headLine: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', gap: 12 },
  link: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  line: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13, fontVariant: ['tabular-nums'] },
  split: { flexDirection: { xs: 'column', xl: 'row' }, gap: 28, alignItems: 'stretch' },
  mapCol: { flex: 3, minWidth: 0, gap: 8 },
  sideCol: { flex: 2, minWidth: 0, gap: 28 },
  half: { flex: 1, minWidth: 0 },
  block: { gap: 10 },
  blockHead: { gap: 2, paddingBottom: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  clockRow: { gap: 5, paddingVertical: 4 },
  clockTop: { flexDirection: 'row', justifyContent: 'space-between', gap: 12 },
  clockLeft: { color: theme.gold.text, fontFamily: theme.font.sansSemi, fontSize: 14, fontVariant: ['tabular-nums'], flexShrink: 0, minWidth: 120, textAlign: 'right' },
  track: { height: 6, backgroundColor: theme.gold.faint },
  fill: { height: 6 },
  waitRow: { paddingVertical: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  tRow: { flexDirection: 'row', alignItems: 'center', gap: 14, paddingVertical: 10, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  prio: { width: 36, fontFamily: theme.font.sansSemi, fontSize: 13 },
}));
