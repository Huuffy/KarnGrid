/**
 * Security and audit (S16 / S17): is the platform itself trustworthy? Telemetry pipeline health (signed ingest, store
 * sink, realtime), detection health, the hash-chained audit log (verify on demand), the ledger anchors, security
 * events and sessions. Each section shows only with its permission; anything unreachable says so, never zero.
 */
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { http } from '../../lib/api/client';
import type { User } from '../../lib/api/types';
import { ragColor } from '../../theme/tokens';

const get = async <T,>(url: string, params?: Record<string, unknown>) => (await http.get<T>(url, { params, timeout: 30000 })).data;
const n = (x: number | null | undefined, d = 0) => (x == null ? '–' : x.toLocaleString('en-IN', { maximumFractionDigits: d }));
const IST = new Intl.DateTimeFormat('en-IN', { timeZone: 'Asia/Kolkata', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });

interface Ingest {
  received: number; accepted: number; msg_per_s: number; rejects: Record<string, number>; lag_ms_avg: number | null; quarantined: number;
  devices_registered: number; devices_with_keys: number; uptime_s: number; nonce_store: string;
  transport?: { mode: string; mqtt_connected: boolean }; store_sink?: { pending_batches: number; sent_rows: number; dropped_rows: number; errors: number };
}
interface Ledger { badge: { state: string; label: string; validators: string; backend: string; reason?: string; block: number | null }; health: { validators: Array<{ org: string; up: boolean; block: number | null }> } }
interface SecEvent { seq: number; ts: number; service: string; actor: string; action: string; target: string | null; outcome: string; detail: Record<string, unknown> }
interface Session { sid: string; created_at: number; last_seen: number; client: string; user_agent: string; ip: string; revoked_at: number | null; current: boolean }

function Stat({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <View style={styles.stat}>
      <Text style={[styles.statValue, tone ? { color: tone } : null]}>{value}</Text>
      <Text style={styles.statLabel}>{label}</Text>
    </View>
  );
}

function Block({ title, sub, children, testID }: { title: string; sub?: string; children: React.ReactNode; testID?: string }) {
  return (
    <View style={styles.block} testID={testID}>
      <View style={styles.blockHead}>
        <Text style={styles.h2}>{title}</Text>
        {sub ? <Text style={styles.dim}>{sub}</Text> : null}
      </View>
      {children}
    </View>
  );
}

export function SecurityScreen({ user }: { user: User }) {
  const { theme } = useUnistyles();
  const qc = useQueryClient();
  const perms = new Set(user.permissions);
  const all = perms.has('*');
  const has = (p: string) => all || perms.has(p);
  const ingest = useQuery({ queryKey: ['sec', 'ingest'], queryFn: () => get<Ingest>('/ingest/ingest/stats'), enabled: has('security:read'), refetchInterval: 5000, retry: false });
  const rt = useQuery({ queryKey: ['sec', 'rt'], queryFn: () => get<{ connections: number; seq: number; nats: boolean }>('/realtime/realtime/stats'), enabled: has('security:read'), refetchInterval: 10_000, retry: false });
  const det = useQuery({ queryKey: ['sec', 'det'], queryFn: () => get<{ rules: number; iocs: number; ml: string; devices: number; areas_reporting: number }>('/sentinel/health/detection'), refetchInterval: 30_000, retry: false });
  const met = useQuery({ queryKey: ['sec', 'met'], queryFn: () => get<{ alerts: number; open_p1: number; mtta_s: number; detection_rate: number; mttd_s: number; truth_episodes: number; detected: number }>('/sentinel/metrics'), refetchInterval: 30_000, retry: false });
  const ledger = useQuery({ queryKey: ['sec', 'ledger'], queryFn: () => get<Ledger>('/ledger/status'), enabled: has('ledger:read'), refetchInterval: 60_000, retry: false });
  const events = useQuery({ queryKey: ['sec', 'events'], queryFn: () => get<SecEvent[]>('/identity/security-events', { limit: 40 }), enabled: has('security:read'), refetchInterval: 15_000, retry: false });
  const sessions = useQuery({ queryKey: ['sec', 'sessions'], queryFn: () => get<Session[]>('/identity/auth/sessions'), refetchInterval: 30_000, retry: false });
  const verify = useMutation({ mutationFn: () => get<{ ok: boolean; first_broken_seq: number | null; checkpoint: { seq: number; hash: string } }>('/identity/audit/verify') });
  const revoke = useMutation({
    mutationFn: async (sid: string) => (await http.delete(`/identity/auth/sessions/${sid}`)).data,
    onSettled: () => void qc.invalidateQueries({ queryKey: ['sec', 'sessions'] }),
  });
  const i = ingest.data;
  const sink = i?.store_sink;
  const dropPct = sink && sink.sent_rows + sink.dropped_rows ? (sink.dropped_rows / (sink.sent_rows + sink.dropped_rows)) * 100 : 0;
  const lb = ledger.data?.badge;
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="security">
      <View style={{ gap: 2 }}>
        <Text style={styles.h1} role="heading" aria-level={1}>Security and audit</Text>
        <Text style={styles.dim}>Can the platform itself be trusted: signed telemetry, detection health, the hash-chained audit log, ledger anchors and who is signed in.</Text>
      </View>

      <Block title="Telemetry pipeline" sub={!has('security:read') ? 'Pipeline statistics are visible to auditors and administrators.' : ingest.isError ? 'Ingest statistics unavailable' : `Signed MQTT ingest (HMAC + nonce in ${i?.nonce_store ?? '–'}), store sink and realtime fan-out · live every 5 s`} testID="sec-ingest">
        {i ? (
          <View style={styles.stats}>
            <Stat label="messages per second" value={n(i.msg_per_s, 1)} />
            <Stat label="accepted / received" value={`${((i.accepted / Math.max(1, i.received)) * 100).toFixed(3)}%`} />
            <Stat label="rejected (bad signature, replay…)" value={n(Object.values(i.rejects).reduce((a, b) => a + b, 0))} tone={Object.keys(i.rejects).length ? theme.rag.warn : undefined} />
            <Stat label="average lag" value={i.lag_ms_avg != null ? `${n(i.lag_ms_avg)} ms` : '–'} tone={(i.lag_ms_avg ?? 0) > 2000 ? theme.rag.warn : undefined} />
            <Stat label="devices with keys" value={`${n(i.devices_with_keys)} / ${n(i.devices_registered)}`} />
            <Stat label="quarantined devices" value={n(i.quarantined)} tone={i.quarantined ? theme.rag.warn : undefined} />
            <Stat label="MQTT" value={i.transport?.mqtt_connected ? 'connected' : 'down'} tone={i.transport?.mqtt_connected ? undefined : theme.rag.crit} />
            {sink ? <Stat label="store sink: rows dropped" value={`${n(sink.dropped_rows)} (${dropPct.toFixed(1)}%)`} tone={sink.dropped_rows ? theme.rag.crit : undefined} /> : null}
            {sink ? <Stat label="store sink: batches waiting" value={n(sink.pending_batches)} tone={sink.pending_batches > 100 ? theme.rag.warn : undefined} /> : null}
            <Stat label="realtime connections" value={rt.data ? n(rt.data.connections) : '–'} />
          </View>
        ) : null}
      </Block>

      <Block title="Detection health" sub={det.data?.ml}>
        <View style={styles.stats}>
          <Stat label="detection rules" value={n(det.data?.rules)} />
          <Stat label="indicators of compromise" value={n(det.data?.iocs)} />
          <Stat label="areas reporting" value={n(det.data?.areas_reporting)} />
          <Stat label="open P1 detections" value={n(met.data?.open_p1)} tone={met.data?.open_p1 ? theme.rag.crit : undefined} />
          <Stat label="mean time to detect" value={met.data ? `${n(met.data.mttd_s / 60, 1)} min` : '–'} />
          <Stat label="mean time to acknowledge" value={met.data ? `${n(met.data.mtta_s / 60, 1)} min` : '–'} />
          <Stat label="attacks detected (simulator truth)" value={met.data ? `${met.data.detected} of ${met.data.truth_episodes}` : '–'} />
        </View>
      </Block>

      <View style={styles.split}>
        <View style={styles.half}>
          <Block title="Audit log" sub="Every state change is appended to a SHA-256 hash chain; verification recomputes it end to end." testID="sec-audit">
            {has('audit:read') ? (
              <>
                <Pressable onPress={() => verify.mutate()} style={styles.btn} accessibilityRole="button" testID="audit-verify">
                  <Text style={styles.btnText}>{verify.isPending ? 'Verifying the chain…' : 'Verify the audit chain now'}</Text>
                </Pressable>
                {verify.data ? (
                  <Text style={[styles.cell, { color: verify.data.ok ? theme.rag.ok : theme.rag.crit }]}>
                    {verify.data.ok ? `Intact through entry ${n(verify.data.checkpoint.seq)} · head ${verify.data.checkpoint.hash.slice(0, 16)}…` : `Broken at entry ${verify.data.first_broken_seq}`}
                  </Text>
                ) : null}
                {verify.isError ? <Text style={styles.dim}>Verification failed to run.</Text> : null}
              </>
            ) : <Text style={styles.dim}>Your role cannot read the audit log (auditors and administrators can).</Text>}
          </Block>
          <Block title="Ledger anchors" sub="Hashes of audit checkpoints, incident reports, firmware and scans are anchored on a 4-validator QBFT network (NLDC, RLDCs, CERT-In)." testID="sec-ledger">
            {lb ? (
              <>
                <View style={styles.inline}>
                  <View style={[styles.dot, { backgroundColor: ragColor(lb.state as 'grey') }]} />
                  <Text style={styles.cell}>{`${lb.label} · validators ${lb.validators}${lb.block != null ? ` · block ${n(lb.block)}` : ''}`}</Text>
                </View>
                {ledger.data!.health.validators.map((v) => (
                  <Text key={v.org} style={styles.meta}>{`${v.org}: ${v.up ? `up, block ${n(v.block)}` : 'not answering'}`}</Text>
                ))}
                {lb.state === 'grey' ? <Text style={styles.meta}>The ledger runs on request (scripts\besu-4node.ps1 start); monitoring never depends on it.</Text> : null}
              </>
            ) : <Text style={styles.dim}>{ledger.isLoading ? 'Asking the validators…' : 'Ledger status unavailable.'}</Text>}
          </Block>
          <Block title="Your sessions" sub="Revoke any session you do not recognise.">
            {(sessions.data ?? []).filter((s) => !s.revoked_at).slice(0, 10).map((s) => (
              <View key={s.sid} style={styles.row}>
                <View style={{ flex: 1, gap: 1 }}>
                  <Text style={styles.cell} numberOfLines={1}>{`${s.client} · ${s.user_agent.slice(0, 60)}`}</Text>
                  <Text style={styles.meta}>{`${s.ip} · signed in ${IST.format(new Date(s.created_at * 1000))}${s.current ? ' · this session' : ''}`}</Text>
                </View>
                {!s.current ? (
                  <Pressable onPress={() => revoke.mutate(s.sid)} style={styles.btnGhost} accessibilityRole="button"><Text style={styles.meta}>Revoke</Text></Pressable>
                ) : null}
              </View>
            ))}
          </Block>
        </View>
        <View style={styles.half}>
          <Block title="Security events" sub="Sign-ins, step-ups, failed MFA, PII reveals, permission denials · live" testID="sec-events">
            {has('security:read') ? (events.data ?? []).map((e) => (
              <View key={e.seq} style={styles.row}>
                <Text style={[styles.badge, { color: e.outcome === 'ok' ? theme.colors.textDim : theme.rag.crit }]}>{e.outcome}</Text>
                <View style={{ flex: 1, gap: 1 }}>
                  <Text style={styles.cell}>{`${e.action.replace(/_/g, ' ').toLowerCase()} · ${e.actor}`}</Text>
                  <Text style={styles.meta}>{`${IST.format(new Date(e.ts * 1000))} · ${e.service} · entry ${e.seq}${e.detail?.ip ? ' · ' + String(e.detail.ip) : ''}`}</Text>
                </View>
              </View>
            )) : <Text style={styles.dim}>Your role cannot read security events (auditors and administrators can).</Text>}
          </Block>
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
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14 },
  block: { gap: 8, marginBottom: 18 },
  blockHead: { gap: 2, paddingBottom: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  stats: { flexDirection: 'row', flexWrap: 'wrap', gap: { xs: 16, xl: 28 } },
  stat: { gap: 2, minWidth: 120 },
  statValue: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 20, fontVariant: ['tabular-nums'] },
  statLabel: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  split: { flexDirection: { xs: 'column', xl: 'row' }, gap: 28 },
  half: { flex: 1, minWidth: 0 },
  btn: { alignSelf: 'flex-start', paddingHorizontal: 12, paddingVertical: 7, borderWidth: 1, borderColor: theme.gold.deep, borderRadius: 2 },
  btnText: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  btnGhost: { paddingHorizontal: 8, paddingVertical: 6 },
  inline: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  dot: { width: 10, height: 10, borderRadius: 5 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 7, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  badge: { width: 56, fontFamily: theme.font.sansSemi, fontSize: 12 },
}));
