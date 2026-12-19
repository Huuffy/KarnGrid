/**
 * Respond, grouped queue: attacks as campaigns and failures as clusters, so one decision covers a group.
 * Opening a campaign answers, in plain words: what is happening, why it matters and what to do first; which devices
 * (by name); what Karñ saw on each and why it fired; the alert's proof on the blockchain; and the response for one
 * device (AI insight, price, isolate with two officers, who to call).
 */
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { http } from '../../lib/api/client';
import { commandApi, type Campaign, type FailureGroup } from '../../lib/api/command';
import { cyberDemoApi, type PlainClass } from '../../lib/api/cyberdemo';
import { useSession } from '../../stores/session';
import { domainParam, targetInfo, useTarget, type Target } from '../../stores/target';
import { ProofPanel, isShadow, istTime, plainName, usePlain, whyFired } from '../cyberdemo/explain';
import { Mitigate, useIsolations } from '../cyberdemo/Mitigate';
import { IsolatePanel } from '../register/RegisterScreen';

const n = (x: number) => x.toLocaleString('en-IN');
const ago = (ts: number) => {
  const s = Math.max(0, Date.now() / 1000 - ts);
  return s < 3600 ? `${Math.round(s / 60)} min` : s < 86400 ? `${(s / 3600).toFixed(1)} h` : `${Math.round(s / 86400)} d`;
};
const errText = (e: unknown) => JSON.stringify((e as { response?: { data?: { detail?: unknown } } }).response?.data?.detail ?? 'failed');
const PRIO_WORD: Record<string, string> = { P1: 'Critical', P2: 'High', P3: 'Medium', P4: 'Low' };

export function CampaignQueue() {
  const { theme } = useUnistyles();
  const qc = useQueryClient();
  const perms = new Set(useSession((s) => s.user?.permissions) ?? []);
  const target = useTarget((s) => s.target);
  const dom = domainParam(target);
  const plain = usePlain();
  const camp = useQuery({ queryKey: ['respond', 'campaigns', target], queryFn: () => commandApi.campaigns(dom), refetchInterval: 15_000 });
  const fail = useQuery({ queryKey: ['respond', 'failures', target], queryFn: () => commandApi.failures(dom), refetchInterval: 20_000 });
  const [open, setOpen] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [showFail, setShowFail] = useState(false);
  const ack = async (label: string, url: string, body: object) => {
    try {
      const r = (await http.post<{ acknowledged: number }>(url, body)).data;
      setMsg(`${label}: ${n(r.acknowledged)} alerts acknowledged`);
      void qc.invalidateQueries({ queryKey: ['respond'] });
      void qc.invalidateQueries({ queryKey: ['command'] });
    } catch (e) {
      setMsg(`${label}: not acknowledged (${errText(e)})`);
    }
  };
  const prioColor = (p: string) => (p === 'P1' ? theme.rag.crit : p === 'P2' ? theme.rag.warn : theme.colors.textDim);
  const sevColor = (s: string) => (s === 'critical' ? theme.rag.crit : s === 'high' ? theme.rag.warn : theme.colors.textDim);
  const camps = camp.data?.campaigns ?? [];

  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="campaign-queue">
      <View style={{ gap: 4 }}>
        <Text style={styles.h1} role="heading" aria-level={1}>{target === 'all' ? 'Respond' : `Respond: ${targetInfo(target).plain}`}</Text>
        <Text style={styles.dim}>Each card is one attack, grouped across devices. Open it to see what is happening, the proof, and how to stop it.</Text>
      </View>
      {msg ? <Text style={styles.msg}>{msg}</Text> : null}

      <View style={styles.summary}>
        <Sum v={camps.length} k="attacks open" c={camps.length ? theme.rag.crit : theme.rag.ok} />
        <Sum v={camps.reduce((s, c) => s + c.devices, 0)} k="devices hit" c={theme.rag.warn} />
        <Sum v={camps.reduce((s, c) => s + c.unacked, 0)} k="not yet looked at" c={theme.gold.base} />
        <Sum v={camp.data?.shadow_open ?? 0} k="model-only hints (not acted on)" c={theme.colors.textDim} />
      </View>

      {camp.isError ? <Text style={styles.dim}>Sentinel unavailable.</Text> : null}
      {camp.data && !camps.length ? <Text style={styles.dim}>No attack is open here.</Text> : null}
      {camps.map((c: Campaign) => {
        const k = 'c' + c.domain + c.canonical_class;
        const p: PlainClass | undefined = (c as Campaign & { plain?: PlainClass }).plain ?? plain.data?.classes[c.canonical_class];
        const isOpen = open === k;
        return (
          <View key={k} style={[styles.camp, { borderLeftColor: prioColor(c.worst) }]} testID={`camp-${c.canonical_class}`}>
            <Pressable onPress={() => setOpen(isOpen ? null : k)} style={styles.campHead} accessibilityRole="button" aria-expanded={isOpen}>
              <View style={[styles.prioPill, { backgroundColor: prioColor(c.worst) }]}><Text style={styles.prioText}>{PRIO_WORD[c.worst] ?? c.worst}</Text></View>
              <View style={{ flex: 1, gap: 2 }}>
                <Text style={styles.campTitle}>{`${p?.name ?? plainName(c.canonical_class)} · ${targetInfo(c.domain as Target).plain}`}</Text>
                <Text style={styles.meta}>{`${n(c.devices)} device${c.devices === 1 ? '' : 's'} in ${c.areas} area${c.areas === 1 ? '' : 's'} · started ${ago(c.first_seen)} ago · latest ${ago(c.last_seen)} ago${c.unacked ? ` · ${n(c.unacked)} not looked at` : ''}`}</Text>
              </View>
              <Text style={styles.chev}>{isOpen ? '−' : '+'}</Text>
            </Pressable>
            {isOpen ? <CampaignBody c={c} p={p} noveltyMin={plain.data?.novelty_min} canAck={perms.has('cyberalert:act')} onAck={() => ack('Campaign', '/sentinel/campaigns/ack', { domain: c.domain, canonical_class: c.canonical_class })} /> : null}
          </View>
        );
      })}

      <Pressable onPress={() => setShowFail(!showFail)} style={styles.failHead}>
        <Text style={styles.h2}>{`Equipment failures (${fail.data?.length ?? '…'} clusters) ${showFail ? '−' : '+'}`}</Text>
        <Text style={styles.meta}>Faults, not attacks: voltage, temperature, silent devices. Grouped so one crew decision covers a cluster.</Text>
      </Pressable>
      {showFail ? (fail.data ?? []).map((g: FailureGroup) => (
        <FailureRow key={g.rule + g.domain} g={g} color={sevColor(g.worst)} canAck={perms.has('alert:act')}
          onAck={() => ack('Cluster', '/alerts/alerts/groups/ack', { rule: g.rule, domain: g.domain })} />
      )) : null}
    </ScrollView>
  );
}

function CampaignBody({ c, p, noveltyMin, canAck, onAck }: { c: Campaign; p?: PlainClass; noveltyMin?: number; canAck: boolean; onAck: () => void }) {
  const { theme } = useUnistyles();
  const ids = c.sample_devices.slice(0, 16);
  const loc = useQuery({ queryKey: ['locate', ids.join(',')], queryFn: () => commandApi.locate(ids), enabled: ids.length > 0, staleTime: 10 * 60_000 });
  const name = new Map((loc.data ?? []).map((d) => [d.device_id, d.name ?? d.device_id]));
  const isoBy = useIsolations();
  const [dev, setDev] = useState<string>(ids[0]);
  const alerts = useQuery({ queryKey: ['respond', 'dev-alerts', dev], queryFn: () => cyberDemoApi.alerts(dev), enabled: !!dev, refetchInterval: 15000 });
  const mine = (alerts.data ?? []).filter((a) => a.canonical_class === c.canonical_class || !isShadow(a)).slice(0, 5);
  return (
    <View style={styles.body}>
      {p ? (
        <View style={styles.plainRow}>
          <Plain k="What is happening" v={p.what} />
          <Plain k="Why it matters" v={p.why} />
          <Plain k="Do first" v={p.first} hi />
        </View>
      ) : null}
      <View>
        <Text style={styles.h4}>{`Devices hit (${n(c.devices)}${c.devices > ids.length ? `, showing ${ids.length}` : ''}) · areas ${c.area_codes.join(', ')}`}</Text>
        <View style={styles.devs}>
          {ids.map((d) => {
            const st = isoBy.get(d)?.state;
            const col = st === 'active' ? theme.rag.ok : st === 'pending_approval' ? theme.gold.base : theme.rag.crit;
            return (
              <Pressable key={d} onPress={() => setDev(d)} style={[styles.devChip, { borderColor: col }, dev === d && { backgroundColor: theme.colors.well }]} testID={`dev-${d}`}>
                <View style={[styles.dot, { backgroundColor: col }]} />
                <Text style={styles.devText} numberOfLines={1}>{name.get(d) ?? d}</Text>
              </Pressable>
            );
          })}
        </View>
      </View>
      <View style={styles.split}>
        <View style={styles.left}>
          <Text style={styles.h4}>{`What Karñ saw on ${name.get(dev) ?? dev}`}</Text>
          {alerts.isPending ? <Text style={styles.meta}>Loading…</Text> : null}
          {mine.map((a) => (
            <View key={a.alert_id} style={[styles.alert, { borderLeftColor: isShadow(a) ? theme.rag.none : theme.rag.crit }]}>
              <View style={styles.rowBetween}>
                <Text style={styles.alertTitle} numberOfLines={1}>{a.title.replace('[shadow] ', '')}</Text>
                <Text style={[styles.prio, { color: isShadow(a) ? theme.rag.none : theme.rag.crit }]}>{isShadow(a) ? 'model only' : a.priority}</Text>
              </View>
              <Text style={styles.meta}>{`${istTime(Math.max(a.ts, (a as typeof a & { last_ts?: number }).last_ts ?? a.ts))} IST · fired ${a.count}× · ${a.alert_id}`}</Text>
              <Text style={styles.metaSmall}>{whyFired(a, noveltyMin)}</Text>
            </View>
          ))}
          {!alerts.isPending && !mine.length ? <Text style={styles.meta}>No open alert on this device.</Text> : null}
          <ProofPanel keys={[...mine.slice(0, 3).map((a) => a.alert_id), dev]} max={5} />
          {canAck && c.unacked > 0 ? (
            <Pressable style={styles.btnGold} onPress={onAck}><Text style={styles.btnGoldText}>{`Mark all ${n(c.unacked)} alerts as looked at`}</Text></Pressable>
          ) : null}
        </View>
        <View style={styles.right}>
          <Mitigate key={dev} deviceId={dev} />
        </View>
      </View>
    </View>
  );
}

function FailureRow({ g, color, canAck, onAck }: { g: FailureGroup; color: string; canAck: boolean; onAck: () => void }) {
  const [open, setOpen] = useState(false);
  const [dev, setDev] = useState<string | null>(null);
  return (
    <View style={[styles.camp, { borderLeftColor: color }]}>
      <Pressable onPress={() => setOpen(!open)} style={styles.campHead}>
        <View style={[styles.prioPill, { backgroundColor: color }]}><Text style={styles.prioText}>{g.worst}</Text></View>
        <View style={{ flex: 1, gap: 2 }}>
          <Text style={styles.campTitle}>{`${g.title} · ${targetInfo(g.domain as Target).plain}`}</Text>
          <Text style={styles.meta}>{`${n(g.alerts)} alerts · ${g.areas} areas · oldest ${ago(g.oldest)} · ${n(g.sla_breached)} past SLA · ${n(g.dispatched)} crews sent`}</Text>
        </View>
        <Text style={styles.chev}>{open ? '−' : '+'}</Text>
      </Pressable>
      {open ? (
        <View style={styles.body}>
          <View style={styles.devs}>
            {g.sample_devices.slice(0, 16).map((d) => (
              <Pressable key={d} onPress={() => setDev(dev === d ? null : d)} style={styles.devChip}><Text style={styles.devText}>{d}</Text></Pressable>
            ))}
          </View>
          {dev ? <IsolatePanel key={dev} id={dev} /> : null}
          {canAck ? <Pressable style={styles.btnGold} onPress={onAck}><Text style={styles.btnGoldText}>Acknowledge the cluster</Text></Pressable> : null}
        </View>
      ) : null}
    </View>
  );
}

function Plain({ k, v, hi }: { k: string; v: string; hi?: boolean }) {
  const { theme } = useUnistyles();
  return (
    <View style={[styles.plain, hi && { borderColor: theme.rag.ok }]}>
      <Text style={[styles.plainK, hi && { color: theme.rag.ok }]}>{k}</Text>
      <Text style={styles.cell}>{v}</Text>
    </View>
  );
}

function Sum({ v, k, c }: { v: number; k: string; c: string }) {
  return (
    <View style={styles.sum}>
      <Text style={[styles.sumV, { color: c }]}>{n(v)}</Text>
      <Text style={styles.metaSmall}>{k}</Text>
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 16, xl: 24 }, paddingVertical: 20, gap: 14 },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 24, xl: 28 } },
  h2: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 16 },
  h4: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 14, marginBottom: 6 },
  dim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  metaSmall: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11, lineHeight: 15 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 18, flexShrink: 1 },
  msg: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  rowBetween: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', gap: 8 },
  summary: { flexDirection: 'row', flexWrap: 'wrap', gap: 10 },
  sum: { minWidth: 150, padding: 12, gap: 2, backgroundColor: theme.colors.well, borderRadius: 8 },
  sumV: { fontFamily: theme.font.sansSemi, fontSize: 26 },
  camp: { borderWidth: 1, borderColor: theme.colors.rule, borderLeftWidth: 5, borderRadius: 8 },
  campHead: { flexDirection: 'row', alignItems: 'center', gap: 12, padding: 12 },
  prioPill: { paddingHorizontal: 9, paddingVertical: 4, borderRadius: 10, minWidth: 70, alignItems: 'center' },
  prioText: { color: '#000000', fontFamily: theme.font.sansSemi, fontSize: 11.5 },
  campTitle: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 15 },
  chev: { width: 18, color: theme.gold.base, fontFamily: theme.font.sansSemi, fontSize: 20, textAlign: 'center' },
  body: { paddingHorizontal: 14, paddingBottom: 14, gap: 14 },
  plainRow: { flexDirection: { xs: 'column', xl: 'row' }, gap: 10 },
  plain: { flex: 1, padding: 10, gap: 4, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 6 },
  plainK: { color: theme.colors.textDim, fontFamily: theme.font.sansSemi, fontSize: 11, textTransform: 'uppercase', letterSpacing: 0.5 },
  devs: { flexDirection: 'row', flexWrap: 'wrap', gap: 6 },
  devChip: { flexDirection: 'row', alignItems: 'center', gap: 6, paddingHorizontal: 8, paddingVertical: 5, borderWidth: 1.5, borderColor: theme.colors.rule,
    borderRadius: 6, maxWidth: 240 },
  devText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  dot: { width: 8, height: 8, borderRadius: 4 },
  split: { flexDirection: { xs: 'column', xl: 'row' }, gap: 16, alignItems: 'flex-start' },
  left: { flex: 1, minWidth: 0, width: '100%', gap: 8 },
  right: { flex: 1, minWidth: 0, width: '100%' },
  alert: { gap: 2, padding: 8, borderLeftWidth: 4, borderRadius: 4, backgroundColor: theme.colors.well },
  alertTitle: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 13.5, flexShrink: 1 },
  prio: { fontFamily: theme.font.sansSemi, fontSize: 12 },
  failHead: { gap: 2, paddingTop: 10, borderTopWidth: 1, borderTopColor: theme.colors.rule },
  btnGold: { minHeight: 34, paddingHorizontal: 14, justifyContent: 'center', backgroundColor: theme.gold.base, borderRadius: 6, alignSelf: 'flex-start' },
  btnGoldText: { color: '#000000', fontFamily: theme.font.sansSemi, fontSize: 13 },
}));
