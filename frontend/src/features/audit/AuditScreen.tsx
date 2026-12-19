/**
 * Audit trail: every action by every service and person, from the shared hash-chained log. Search by who, what,
 * service, object and time; open any object (alert, incident, isolation, device, run) to see its whole history in
 * order, including the objects it led to; verify the chain; export (step-up, audited). National auditors and admins.
 */
import { useMutation, useQuery } from '@tanstack/react-query';
import { useLocalSearchParams } from 'expo-router';
import { useState } from 'react';
import { Platform, Pressable, ScrollView, Text, TextInput, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { FilterPick } from '../../components/ui/FilterPick';
import { withStepUp } from '../../components/ui/StepUp';
import { http } from '../../lib/api/client';
import type { User } from '../../lib/api/types';

interface Entry { seq: number; ts: number; service: string; actor: string; action: string; target: string | null; outcome: string; detail: Record<string, unknown>; hash: string; prev_hash: string; via?: string }
interface Facets { services: { value: string; n: number }[]; actions: { value: string; service: string; n: number }[]; actors: { value: string; n: number }[] }

const api = {
  events: async (p: Record<string, unknown>) => (await http.get<{ total: number; items: Entry[] }>('/identity/audit/events', { params: p, timeout: 60000 })).data,
  facets: async () => (await http.get<Facets>('/identity/audit/facets', { timeout: 60000 })).data,
  trail: async (key: string) => (await http.get<{ key: string; linked: string[]; items: Entry[]; checkpoint: { seq: number; hash: string } }>(`/identity/audit/trail/${encodeURIComponent(key)}`, { timeout: 60000 })).data,
  verify: async () => (await http.get<{ ok: boolean; first_broken_seq: number | null; checkpoint: { seq: number; hash: string } }>('/identity/audit/verify', { timeout: 120000 })).data,
  exportCsv: async (p: Record<string, unknown>) => (await http.get<string>('/identity/audit/export.csv', { params: p, responseType: 'text', timeout: 120000 })).data,
};
const IST = new Intl.DateTimeFormat('en-IN', { timeZone: 'Asia/Kolkata', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
const RANGES = [{ k: '1h', s: 3600, l: 'Last hour' }, { k: '24h', s: 86400, l: 'Last 24 hours' }, { k: '7d', s: 7 * 86400, l: 'Last 7 days' }, { k: 'all', s: 0, l: 'All time' }];
const ID = /\b((?:INC|ISO|AL|CX|WO|ST|RBJ|PR|DEV)-[A-Za-z0-9_-]{4,40})\b/g;
const pretty = (a: string) => a.replace(/[._]/g, ' ').toLowerCase();
const isPerson = (actor: string) => !actor.startsWith('svc:') && !actor.startsWith('system');

function Detail({ d, onOpen }: { d: Record<string, unknown>; onOpen: (k: string) => void }) {
  const text = Object.entries(d).filter(([, v]) => v != null && v !== '').map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`).join(' · ');
  const parts = text.split(ID);
  return (
    <Text style={styles.meta}>
      {parts.map((p, i) => (i % 2 === 1
        ? <Text key={i} style={styles.idLink} onPress={() => onOpen(p)}>{p}</Text>
        : <Text key={i}>{p}</Text>))}
    </Text>
  );
}

function Row({ e, onOpen, showVia }: { e: Entry; onOpen: (k: string) => void; showVia?: boolean }) {
  const { theme } = useUnistyles();
  return (
    <View style={styles.row} testID="audit-row">
      <View style={styles.when}>
        <Text style={styles.cellSm}>{IST.format(new Date(e.ts * 1000))}</Text>
        <Text style={styles.seq}>{`#${e.seq}`}</Text>
      </View>
      <View style={{ width: 190 }}>
        <Text style={[styles.actor, isPerson(e.actor) && { color: theme.gold.text }]} numberOfLines={2}>
          {e.actor.split(ID).map((part, i) => (i % 2 === 1 ? <Text key={i} style={styles.idLink} onPress={() => onOpen(part)}>{part}</Text> : part))}
        </Text>
        <Text style={styles.seq}>{e.service}</Text>
      </View>
      <View style={{ flex: 1, gap: 2, minWidth: 0 }}>
        <Text style={[styles.cell, e.outcome !== 'ok' && { color: theme.rag.crit }]}>
          {pretty(e.action)}{e.outcome !== 'ok' ? ` (${e.outcome})` : ''}
          {e.target ? <Text> · <Text style={styles.idLink} onPress={() => onOpen(e.target!)}>{e.target}</Text></Text> : null}
          {showVia && e.via ? <Text style={styles.seq}>{`  via ${e.via}`}</Text> : null}
        </Text>
        <Detail d={e.detail} onOpen={onOpen} />
      </View>
    </View>
  );
}

export function AuditScreen({ user }: { user: User }) {
  const { theme } = useUnistyles();
  const params = useLocalSearchParams<{ key?: string }>();
  const national = user.scope.level === 'national';
  const [f, setF] = useState<Record<string, string | null>>({ people: 'yes' });
  const [range, setRange] = useState('24h');
  const [text, setText] = useState('');
  const [page, setPage] = useState(0);
  const [key, setKey] = useState<string | null>(typeof params.key === 'string' ? params.key : null);
  const facets = useQuery({ queryKey: ['audit', 'facets'], queryFn: api.facets, enabled: national, staleTime: 5 * 60_000 });
  const r = RANGES.find((x) => x.k === range)!;
  const q = {
    actor: f.actor ?? undefined, action: f.action ?? undefined, service: f.service ?? undefined, q: text.trim() || undefined,
    since: r.s ? Date.now() / 1000 - r.s : undefined, people: f.people === 'yes' || undefined, limit: 100, offset: page * 100,
  };
  const ev = useQuery({ queryKey: ['audit', 'events', q], queryFn: () => api.events(q), enabled: national, refetchInterval: 15_000, placeholderData: (p) => p });
  const trail = useQuery({ queryKey: ['audit', 'trail', key], queryFn: () => api.trail(key!), enabled: national && !!key });
  const verify = useMutation({ mutationFn: api.verify });
  const items = ev.data?.items ?? [];
  const doExport = async () => {
    const csv = await withStepUp(() => api.exportCsv({ ...q, limit: undefined, offset: undefined }));
    if (Platform.OS === 'web') {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
      a.download = 'karna_audit_trail.csv';
      a.click();
    }
  };
  if (!national) {
    return <View style={styles.screen}><View style={styles.content}><Text style={styles.h1}>Audit trail</Text>
      <Text style={styles.dim}>The audit trail spans every control area, so it is open to national auditors and administrators only.</Text></View></View>;
  }
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="audit">
      <View style={styles.headRow}>
        <View style={{ flex: 1, gap: 2 }}>
          <Text style={styles.h1} role="heading" aria-level={1}>Audit trail</Text>
          <Text style={styles.dim}>Who did what, when, to which object: every service writes to one append-only, hash-chained log. Tap any id to see its full history.</Text>
        </View>
        <View style={{ alignItems: 'flex-end', gap: 6 }}>
          <Pressable onPress={() => verify.mutate()} style={styles.btn} testID="audit-verify"><Text style={styles.btnText}>{verify.isPending ? 'Verifying…' : 'Verify the chain'}</Text></Pressable>
          {verify.data ? (
            <Text style={[styles.meta, { color: verify.data.ok ? theme.rag.ok : theme.rag.crit }]}>
              {verify.data.ok ? `Intact: ${verify.data.checkpoint.seq.toLocaleString('en-IN')} entries, head ${verify.data.checkpoint.hash.slice(0, 12)}…` : `Broken at #${verify.data.first_broken_seq}`}
            </Text>
          ) : null}
          {user.permissions.includes('audit:export') ? (
            <Pressable onPress={doExport} style={styles.btn} testID="audit-export"><Text style={styles.btnText}>Export CSV (confirms identity, audited)</Text></Pressable>
          ) : null}
        </View>
      </View>

      {key ? (
        <View style={styles.trail} testID="audit-trail">
          <View style={styles.headRow}>
            <View style={{ flex: 1 }}>
              <Text style={styles.h2}>{`History of ${key}`}</Text>
              <Text style={styles.dim}>{trail.data ? `${trail.data.items.length} entries, oldest first${trail.data.linked.length ? `; includes what it led to: ${trail.data.linked.join(', ')}` : ''}` : 'Loading…'}</Text>
            </View>
            <Pressable onPress={() => setKey(null)} style={styles.btn}><Text style={styles.btnText}>Close</Text></Pressable>
          </View>
          {(trail.data?.items ?? []).map((e, i) => (
            <View key={e.seq} style={styles.tlRow}>
              <View style={styles.tlRail}>
                <View style={[styles.tlDot, { backgroundColor: isPerson(e.actor) ? theme.gold.base : theme.colors.textDim }]} />
                {i < (trail.data?.items.length ?? 0) - 1 ? <View style={styles.tlLine} /> : null}
              </View>
              <View style={{ flex: 1 }}><Row e={e} onOpen={setKey} showVia /></View>
            </View>
          ))}
        </View>
      ) : null}

      <View style={styles.filters}>
        <TextInput value={text} onChangeText={(v) => { setText(v); setPage(0); }} placeholder="Search an id (INC-, ISO-, AL-, DEV-…), a person or any text"
          placeholderTextColor="#8A8478" style={styles.search} testID="audit-search"
          onSubmitEditing={() => { const m = text.trim().match(/^(INC|ISO|AL|CX|WO|ST|RBJ|PR|DEV)-\S+$/); if (m) setKey(text.trim()); }} />
        <FilterPick label="Who" width={160} value={f.actor ?? null} onChange={(v) => { setPage(0); setF((x) => ({ ...x, actor: v })); }} testID="audit-f-actor"
          options={(facets.data?.actors ?? []).map((a) => ({ value: a.value, n: a.n }))} />
        <FilterPick label="Action" width={190} value={f.action ?? null} onChange={(v) => { setPage(0); setF((x) => ({ ...x, action: v })); }} testID="audit-f-action"
          options={(facets.data?.actions ?? []).map((a) => ({ value: a.value, label: `${pretty(a.value)} (${a.service})`, n: a.n }))} />
        <FilterPick label="Service" width={140} value={f.service ?? null} onChange={(v) => { setPage(0); setF((x) => ({ ...x, service: v })); }} testID="audit-f-service"
          options={(facets.data?.services ?? []).map((a) => ({ value: a.value, n: a.n }))} />
        {RANGES.map((x) => (
          <Pressable key={x.k} onPress={() => { setRange(x.k); setPage(0); }} style={[styles.chip, range === x.k && styles.chipOn]}><Text style={styles.chipText}>{x.l}</Text></Pressable>
        ))}
        <Pressable onPress={() => setF((x) => ({ ...x, people: x.people === 'yes' ? null : 'yes' }))} style={[styles.chip, f.people === 'yes' && styles.chipOn]} testID="audit-people">
          <Text style={styles.chipText}>People only (hide automatic events)</Text>
        </Pressable>
      </View>

      <View>
        <View style={styles.listHead}>
          <Text style={styles.h2}>{ev.data ? `${ev.data.total.toLocaleString('en-IN')} entries match` : 'Loading…'}</Text>
          <Text style={styles.meta}>{f.people === 'yes' ? 'Showing actions by people; turn off "People only" to include service events.' : 'Newest first.'}</Text>
        </View>
        {items.map((e) => <Row key={e.seq} e={e} onOpen={setKey} />)}
        {ev.data && items.length === 0 ? <Text style={styles.dim}>Nothing matches. Widen the time range or clear a filter.</Text> : null}
        <View style={styles.pager}>
          <Pressable disabled={page === 0} onPress={() => setPage((x) => x - 1)} style={[styles.btn, page === 0 && { opacity: 0.4 }]}><Text style={styles.btnText}>Newer</Text></Pressable>
          <Text style={styles.meta}>{`Page ${page + 1}`}</Text>
          <Pressable disabled={(page + 1) * 100 >= (ev.data?.total ?? 0)} onPress={() => setPage((x) => x + 1)} style={styles.btn}><Text style={styles.btnText}>Older</Text></Pressable>
        </View>
      </View>
    </ScrollView>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 16, xl: 28 }, paddingVertical: { xs: 16, xl: 24 }, gap: { xs: 18, xl: 22 } },
  headRow: { flexDirection: { xs: 'column', xl: 'row' }, gap: 12, alignItems: { xs: 'flex-start', xl: 'flex-start' } },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 26, xl: 36 }, letterSpacing: -0.4 },
  h2: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 17 },
  dim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 14 },
  cellSm: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 12, fontVariant: ['tabular-nums'] },
  seq: { color: theme.colors.textDim, fontFamily: theme.font.mono, fontSize: 11 },
  actor: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 13 },
  idLink: { color: theme.gold.text, fontFamily: theme.font.mono, fontSize: 12, textDecorationLine: 'underline' },
  filters: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, alignItems: 'center' },
  search: { minWidth: 300, flexGrow: 1, color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13, borderWidth: 1, borderColor: theme.colors.rule, paddingHorizontal: 10, paddingVertical: 7, backgroundColor: theme.colors.panel },
  chip: { paddingHorizontal: 10, paddingVertical: 5, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 14 },
  chipOn: { borderColor: theme.gold.base, backgroundColor: theme.colors.well },
  chipText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  btn: { paddingHorizontal: 12, paddingVertical: 7, borderWidth: 1, borderColor: theme.gold.deep },
  btnText: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  listHead: { gap: 2, paddingBottom: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  row: { flexDirection: 'row', gap: 12, paddingVertical: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule, alignItems: 'flex-start' },
  when: { width: 132, gap: 1 },
  pager: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingTop: 10 },
  trail: { gap: 4, padding: 14, borderWidth: 1, borderColor: theme.gold.deep, backgroundColor: theme.colors.panel },
  tlRow: { flexDirection: 'row', gap: 8 },
  tlRail: { width: 14, alignItems: 'center', paddingTop: 12 },
  tlDot: { width: 10, height: 10, borderRadius: 5 },
  tlLine: { flex: 1, width: 2, backgroundColor: theme.colors.rule, marginTop: 2 },
}));
