/**
 * Mitigate one attacked device (Live demo and Respond): status, three facts (started, attack type, report due), the
 * price (isolate vs not stopped), choose a level, Isolate with the two-person rule as two officer cards, Recover by
 * the crew's site report, who to call, what stands in, and the AI briefing (one cached call; "Ask again" refreshes).
 */
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Linking, Pressable, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { approveAsSecondOfficer, cyberDemoApi, type Brief } from '../../lib/api/cyberdemo';
import { isolationApi, type Isolation } from '../../lib/api/register';
import { useSession } from '../../stores/session';
import { plainName, usePlain } from './explain';

const inr = (n: number | null | undefined) => (n == null ? '–' : `₹${Math.round(n).toLocaleString('en-IN')}`);
const errText = (e: unknown) =>
  String((e as { response?: { data?: { detail?: unknown } } }).response?.data?.detail ?? (e as Error)?.message ?? 'failed');

export function useBrief(deviceId: string | null, since?: number | null) {
  return useQuery({ queryKey: ['cyberdemo', 'brief', deviceId, since ?? null], queryFn: () => cyberDemoApi.brief(deviceId!, since),
    enabled: !!deviceId, refetchInterval: 15000 });
}

export function useIsolations() {
  const q = useQuery({ queryKey: ['iso', 'list'], queryFn: () => isolationApi.list(), refetchInterval: 4000 });
  const by = new Map<string, Isolation>();
  for (const x of [...(q.data ?? [])].sort((a, b) => a.ts_requested - b.ts_requested)) by.set(x.device_id, x);
  return by;
}

export function Mitigate({ deviceId, since, recommended }: { deviceId: string; since?: number | null; recommended?: string }) {
  const { theme } = useUnistyles();
  const qc = useQueryClient();
  const me = useSession((s) => s.user?.username) ?? 'you';
  const plain = usePlain();
  const brief = useBrief(deviceId, since);
  const isoBy = useIsolations();
  const [level, setLevel] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [aiBusy, setAiBusy] = useState(false);
  const [aiErr, setAiErr] = useState<string | null>(null);
  const [showCalls, setShowCalls] = useState(true);
  const b: Brief | undefined = brief.data;
  if (brief.isPending) return <Text style={styles.meta}>Working out the response…</Text>;
  if (brief.isError || !b) return <Text style={styles.meta}>{`The response facts could not be loaded: ${errText(brief.error)}`}</Text>;

  const iso = isoBy.get(b.device.id);
  const active = iso?.state === 'active';
  const pending = iso?.state === 'pending_approval';
  const lvKey = level ?? (recommended && b.isolation_levels[recommended] ? recommended : 'L3' in b.isolation_levels ? 'L3' : 'L1');
  const lv = b.isolation_levels[lvKey];
  const un = b.unstopped;
  const max = Math.max(lv?.total_inr ?? 0, un.total_inr, 1);
  const top = b.predicted[0];
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['iso', 'list'] });
    void qc.invalidateQueries({ queryKey: ['cyberdemo', 'brief', b.device.id] });
  };
  const run = async (fn: () => Promise<string>) => {
    setBusy(true);
    setMsg(null);
    try { setMsg(await fn()); refresh(); } catch (e) { setMsg(`Failed: ${errText(e)}`); } finally { setBusy(false); }
  };
  const isolate = () => run(async () => {
    const r = await isolationApi.request({ device_id: b.device.id, level: lvKey,
      reason: `${top ? plainName(top.class, plain.data?.classes) : 'Attack'} detected on ${b.device.name ?? b.device.id}` });
    return r.state === 'pending_approval' ? 'Requested. Officer 2 must approve (critical device).' : `Isolated at ${lvKey}.`;
  });
  const approve = () => run(async () => `Approved by ${(await approveAsSecondOfficer(iso!.id, b.device.area)).approver}. Device isolated.`);
  const reject = () => run(async () => { await isolationApi.reject(iso!.id, 'Officer 2 did not approve'); return 'Officer 2 rejected the request.'; });
  const recover = () => run(async () => {
    await isolationApi.siteReport(iso!.id, { cause: 'attack_confirmed', verified_clean: true,
      findings: 'Crew on site restored the device configuration from the signed backup and changed the default password.',
      actions_taken: 'Configuration restored; credentials changed; device re-checked against its firmware baseline.' });
    return 'Field crew reported the device clean: back in service.';
  });
  const askAi = async (fresh: boolean) => {
    setAiBusy(true);
    setAiErr(null);
    try { await cyberDemoApi.ai(b.device.id, { since, fresh }); refresh(); } catch (e) { setAiErr(errText(e)); } finally { setAiBusy(false); }
  };
  const statusColor = active ? theme.rag.ok : pending ? theme.gold.base : top ? theme.rag.crit : theme.colors.textDim;
  const status = active ? `ISOLATED · ${iso!.level}` : pending ? 'WAITING FOR OFFICER 2' : top ? 'UNDER ATTACK' : 'NO ALERT IN THIS RUN';

  return (
    <View style={{ gap: 14 }} testID="mitigate">
      {/* device + status */}
      <View style={[styles.devCard, { borderColor: statusColor }]}>
        <View style={{ flex: 1 }}>
          <Text style={styles.devName}>{b.device.name ?? b.device.id}</Text>
          <Text style={styles.meta}>{`${b.device.class.replace(/_/g, ' ')} · ${b.device.vendor ?? ''} · area ${b.device.area}`}</Text>
        </View>
        <View style={[styles.pill, { backgroundColor: statusColor }]}><Text style={styles.pillText}>{status}</Text></View>
      </View>

      {/* three facts */}
      <View style={styles.tiles}>
        <Tile k="Started" v={b.when.first_detection_ist ? b.when.first_detection_ist.slice(12, 20) : '–'} sub={b.when.minutes_ago != null ? `${b.when.minutes_ago} min ago` : 'no alert yet'} />
        <Tile k="Attack type" v={top ? plainName(top.class, plain.data?.classes) : '–'} sub={top ? `${top.best_priority} · ${top.detections} alert(s)` : ''} />
        <Tile k="CERT-In report due" v={b.incident?.certin_due_ist ? b.incident.certin_due_ist.slice(12, 17) : '–'} sub={b.incident ? b.incident.id : 'no incident yet'} />
      </View>

      {/* price */}
      <View style={styles.box}>
        <Text style={styles.h4}>{`The price over the next ${un.horizon_h} h`}</Text>
        <Bar label={`Isolate at ${lvKey}`} value={lv?.total_inr ?? 0} max={max} color={theme.rag.ok} />
        <Bar label="Do nothing" value={un.total_inr} max={max} color={theme.rag.crit} />
        <Text style={styles.metaSmall}>{`Do nothing: ${un.what}. Planning rates from config, not measured.`}</Text>
      </View>

      {/* level + isolate + two officers */}
      {!active && !pending ? (
        <View style={styles.box}>
          <Text style={styles.h4}>How hard to cut it off</Text>
          <View style={styles.levels}>
            {Object.entries(b.isolation_levels).map(([k, v]) => (
              <Pressable key={k} onPress={() => setLevel(k)} style={[styles.level, lvKey === k && styles.levelOn]} testID={`level-${k}`}>
                <Text style={styles.levelKey}>{`${k}${recommended === k ? ' ★' : ''}`}</Text>
                <Text style={styles.metaSmall}>{v.name}</Text>
                <Text style={styles.metaSmall}>{`data ${v.telemetry ?? '–'} · cmds ${v.commands ?? '–'}`}</Text>
              </Pressable>
            ))}
          </View>
          <Text style={styles.metaSmall}>{b.substitute.items.length ? `Stands in meanwhile: ${b.substitute.items.map((s) => s.name ?? s.device_id).join(', ')}` : 'Nothing stands in: the function is done by hand meanwhile.'}</Text>
          <Pressable onPress={isolate} disabled={busy} style={[styles.btnIso, busy && { opacity: 0.5 }]} testID="isolate">
            <Text style={styles.btnIsoText}>{busy ? 'Isolating…' : `🛡 Isolate at ${lvKey}`}</Text>
          </Pressable>
        </View>
      ) : null}
      {pending || active ? (
        <View style={styles.officers} testID="two-officers">
          <Officer n="1" who={iso!.requested_by} role="requested" done color={theme.rag.ok} />
          <Text style={styles.arrow}>→</Text>
          <View style={[styles.officer, { borderColor: active ? theme.rag.ok : theme.gold.base }]}>
            <Text style={styles.offNum}>Officer 2</Text>
            <Text style={styles.offWho}>{active ? iso!.approved_by ?? '–' : `${b.device.area.toLowerCase()}.operator`}</Text>
            {active ? <Text style={[styles.offState, { color: theme.rag.ok }]}>✓ approved</Text> : (
              <View style={{ gap: 6 }}>
                <Pressable onPress={approve} disabled={busy} style={[styles.btnApprove, busy && { opacity: 0.5 }]} testID="second-approve">
                  <Text style={styles.btnIsoText}>{busy ? '…' : '✓ Approve'}</Text>
                </Pressable>
                <Pressable onPress={reject} disabled={busy} style={styles.btnReject} testID="second-reject">
                  <Text style={styles.btnRejectText}>✗ Reject</Text>
                </Pressable>
              </View>
            )}
          </View>
          <Text style={styles.arrow}>→</Text>
          <View style={[styles.officer, { borderColor: active ? theme.rag.ok : theme.colors.rule }]}>
            <Text style={styles.offNum}>Result</Text>
            <Text style={[styles.offWho, { color: active ? theme.rag.ok : theme.colors.textDim }]}>{active ? `Isolated ${iso!.level}` : 'not yet'}</Text>
            {active ? (
              <Pressable onPress={recover} disabled={busy} style={styles.btnSmall} testID="site-report-release">
                <Text style={styles.btnSmallText}>Crew: cleaned → release</Text>
              </Pressable>
            ) : null}
          </View>
        </View>
      ) : null}
      {msg ? <Text style={[styles.meta, { color: msg.startsWith('Failed') ? theme.rag.crit : theme.rag.ok }]}>{msg}</Text> : null}
      {pending ? <Text style={styles.metaSmall}>{`${me === iso?.requested_by ? 'You' : iso?.requested_by} cannot approve your own request: a critical device needs a second officer (both are in the audit log).`}</Text> : null}

      {/* who to call */}
      <View style={styles.box}>
        <Pressable onPress={() => setShowCalls(!showCalls)}><Text style={styles.h4}>{`📞 Who to call (${b.call.length}) ${showCalls ? '−' : '+'}`}</Text></Pressable>
        {showCalls ? b.call.slice(0, 6).map((c, i) => (
          <View key={`${c.who}-${i}`} style={styles.callRow}>
            <Text style={styles.callNum}>{i + 1}</Text>
            <View style={{ flex: 1 }}>
              <Text style={styles.cell} numberOfLines={1}>{c.who}</Text>
              <Text style={styles.metaSmall} numberOfLines={1}>{`${c.role}${c.eta_min ? ` · ${c.eta_min} min away` : ''}`}</Text>
            </View>
            {c.phone ? <Pressable onPress={() => void Linking.openURL(`tel:${c.phone}`)}><Text style={styles.link}>{c.phone}</Text></Pressable>
              : c.email ? <Pressable onPress={() => void Linking.openURL(`mailto:${c.email}`)}><Text style={styles.link}>✉</Text></Pressable> : null}
          </View>
        )) : null}
      </View>

      {/* AI briefing */}
      <View style={[styles.box, { borderColor: theme.formFill.demo }]} testID="ai-box">
        <View style={styles.rowBetween}>
          <Text style={styles.h4}>✦ AI insight</Text>
          {b.ai ? <Text style={styles.metaSmall}>{`${b.ai.model.split('.').pop()} · ${b.ai.input_tokens + b.ai.output_tokens} tokens${b.ai.cached ? ' · saved' : ''}`}</Text> : null}
        </View>
        {b.ai ? (
          <View style={{ gap: 4 }}>
            {b.ai.answer.headline ? <Text style={styles.cell}>{b.ai.answer.headline}</Text> : null}
            {b.ai.answer.isolate ? <Text style={styles.meta}>{`Recommends ${b.ai.answer.isolate.level ?? ''}: ${b.ai.answer.isolate.why ?? ''}`}</Text> : null}
            {(b.ai.answer.next_steps ?? []).slice(0, 4).map((s, i) => <Text key={i} style={styles.meta}>{`${i + 1}. ${s}`}</Text>)}
          </View>
        ) : null}
        {b.ai_available ? (
          <Pressable onPress={() => askAi(!!b.ai)} disabled={aiBusy} style={[styles.btnSmall, aiBusy && { opacity: 0.5 }]} testID="ask-ai">
            <Text style={styles.btnSmallText}>{aiBusy ? 'Thinking…' : b.ai ? 'Ask again (new call)' : 'Ask AI (one call)'}</Text>
          </Pressable>
        ) : <Text style={styles.meta}>No AI key configured.</Text>}
        {aiErr ? <Text style={[styles.meta, { color: theme.rag.crit }]}>{aiErr}</Text> : null}
      </View>
    </View>
  );
}

function Tile({ k, v, sub }: { k: string; v: string; sub: string }) {
  return (
    <View style={styles.tile}>
      <Text style={styles.tileK}>{k}</Text>
      <Text style={styles.tileV} numberOfLines={2}>{v}</Text>
      <Text style={styles.metaSmall} numberOfLines={1}>{sub}</Text>
    </View>
  );
}

function Officer({ n, who, role, done, color }: { n: string; who: string; role: string; done: boolean; color: string }) {
  return (
    <View style={[styles.officer, { borderColor: color }]}>
      <Text style={styles.offNum}>{`Officer ${n}`}</Text>
      <Text style={styles.offWho}>{who}</Text>
      <Text style={[styles.offState, { color }]}>{done ? `✓ ${role}` : role}</Text>
    </View>
  );
}

function Bar({ label, value, max, color }: { label: string; value: number; max: number; color: string }) {
  return (
    <View style={{ gap: 3 }}>
      <View style={styles.rowBetween}><Text style={styles.meta}>{label}</Text><Text style={[styles.money, { color }]}>{inr(value)}</Text></View>
      <View style={styles.track}><View style={{ height: 10, width: `${Math.max(1.5, (100 * value) / max)}%`, backgroundColor: color, borderRadius: 5 }} /></View>
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  h4: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 14 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  metaSmall: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11, lineHeight: 15 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 18, flexShrink: 1 },
  link: { color: theme.gold.text, fontFamily: theme.font.mono, fontSize: 12 },
  rowBetween: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' },
  devCard: { flexDirection: 'row', alignItems: 'center', gap: 10, padding: 12, borderWidth: 2, borderRadius: 6 },
  devName: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 16 },
  pill: { paddingHorizontal: 10, paddingVertical: 5, borderRadius: 12 },
  pillText: { color: '#000000', fontFamily: theme.font.sansSemi, fontSize: 11, letterSpacing: 0.5 },
  tiles: { flexDirection: 'row', gap: 8 },
  tile: { flex: 1, minWidth: 0, padding: 10, gap: 2, backgroundColor: theme.colors.well, borderRadius: 6 },
  tileK: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 10.5, textTransform: 'uppercase', letterSpacing: 0.5 },
  tileV: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 14 },
  box: { gap: 8, padding: 12, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 6 },
  money: { fontFamily: theme.font.sansSemi, fontSize: 16 },
  track: { height: 10, backgroundColor: theme.colors.rule, borderRadius: 5, overflow: 'hidden' },
  levels: { flexDirection: 'row', gap: 6, flexWrap: 'wrap' },
  level: { flex: 1, minWidth: 80, padding: 8, gap: 1, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 6 },
  levelOn: { borderColor: theme.rag.ok, backgroundColor: theme.colors.well },
  levelKey: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 14 },
  btnIso: { minHeight: 46, justifyContent: 'center', alignItems: 'center', borderRadius: 6, backgroundColor: theme.rag.ok },
  btnIsoText: { color: '#000000', fontFamily: theme.font.sansSemi, fontSize: 15 },
  officers: { flexDirection: 'row', alignItems: 'stretch', gap: 6 },
  officer: { flex: 1, minWidth: 0, padding: 10, gap: 4, borderWidth: 2, borderRadius: 8, alignItems: 'center' },
  offNum: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 11, textTransform: 'uppercase' },
  offWho: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 13, textAlign: 'center' },
  offState: { fontFamily: theme.font.sansSemi, fontSize: 12 },
  arrow: { color: theme.colors.textDim, fontSize: 20, alignSelf: 'center' },
  btnApprove: { minHeight: 38, paddingHorizontal: 12, justifyContent: 'center', alignItems: 'center', borderRadius: 6, backgroundColor: theme.rag.ok },
  btnReject: { minHeight: 30, paddingHorizontal: 12, justifyContent: 'center', alignItems: 'center', borderRadius: 6, borderWidth: 1, borderColor: theme.rag.crit },
  btnRejectText: { color: theme.rag.crit, fontFamily: theme.font.sansMedium, fontSize: 12 },
  btnSmall: { minHeight: 32, paddingHorizontal: 10, justifyContent: 'center', alignItems: 'center', borderRadius: 6, borderWidth: 1,
    borderColor: theme.colors.rule, backgroundColor: theme.colors.well, alignSelf: 'flex-start' },
  btnSmallText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  callRow: { flexDirection: 'row', gap: 8, alignItems: 'center' },
  callNum: { width: 20, height: 20, borderRadius: 10, textAlign: 'center', lineHeight: 20, color: theme.colors.text, backgroundColor: theme.colors.rule,
    fontFamily: theme.font.sansSemi, fontSize: 11 },
}));
