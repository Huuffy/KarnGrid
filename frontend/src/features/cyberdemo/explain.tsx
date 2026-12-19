/**
 * Shared pieces for the cyber pages (Live demo, Respond): plain-language attack names, a one-line "why it fired" for
 * each detection, and the blockchain proof of an alert (audit rows, the block that sealed each one, attestations,
 * and an on-chain re-check).
 */
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Pressable, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { cyberDemoApi, explainApi, type PlainClass } from '../../lib/api/cyberdemo';
import type { CyberAlert } from '../../lib/api/ops';

export function usePlain() {
  return useQuery({ queryKey: ['taxonomy', 'plain'], queryFn: explainApi.plain, staleTime: 3600_000 });
}

export const plainName = (cls: string, plain?: Record<string, PlainClass>) => plain?.[cls]?.name ?? cls.replace(/_/g, ' ');

export const isShadow = (a: CyberAlert) => a.title.startsWith('[shadow]') || a.priority === 'P4';

export const istTime = (ts: number) =>
  new Date(ts * 1000).toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false, timeZone: 'Asia/Kolkata' });

/** One sentence: which detector fired and on what evidence. */
export function whyFired(a: CyberAlert, noveltyMin?: number): string {
  const ex = (a.explain ?? {}) as { novelty?: number; expert_votes?: { model: string; class: string; p: number }[]; rule?: string };
  const votes = (ex.expert_votes ?? []).filter((v) => v.class !== 'normal').sort((x, y) => y.p - x.p);
  if (a.source === 'novelty') {
    const near = votes[0] ? ` Closest known pattern: ${votes[0].class.replace(/_/g, ' ')} (${Math.round(votes[0].p * 100)}%).` : '';
    return `Anomaly model: this traffic scored ${(ex.novelty ?? a.confidence).toFixed(2)} on "unlike anything in training"${noveltyMin != null ? ` (alerts above ${noveltyMin})` : ''}.${near}`;
  }
  if (a.source.startsWith('ml')) {
    const by = votes[0] ? `${votes[0].model}` : 'the ML models';
    return `Machine-learning ${by} classified the traffic as ${a.canonical_class.replace(/_/g, ' ')} (${Math.round(a.confidence * 100)}% sure)${isShadow(a) ? ', in shadow mode: shown, not acted on' : ''}.`;
  }
  if (a.source.startsWith('rule:')) {
    const ev = Object.entries(a.evidence ?? {}).filter(([, v]) => v != null && typeof v !== 'object').slice(0, 3)
      .map(([k, v]) => `${k} = ${typeof v === 'number' ? Math.round(v * 1000) / 1000 : v}`).join(', ');
    return `Rule ${a.source.slice(5)} matched${ev ? `: ${ev}` : ''}.`;
  }
  if (a.source.startsWith('correlation')) return 'Several signals on the same device and site, combined into one attack story.';
  return `Detected by ${a.source}.`;
}

const ACTION_WORDS: Record<string, string> = {
  CYBER_ALERT_OPENED: 'Alert raised', CYBER_NOTIFY: 'Team notified', CYBER_ESCALATED: 'Escalated to the next tier',
  CYBER_ALERT_ACK: 'Acknowledged', CYBER_ALERT_RESOLVE: 'Resolved', CYBER_ACTION: 'Response action', CYBER_STORY_REPORTABLE: 'Marked reportable to CERT-In',
  'isolation.request': 'Isolation requested', 'isolation.approve': 'Isolation approved (2nd officer)', 'isolation.activate': 'Device isolated',
  'isolation.release': 'Isolation released', 'isolation.site_report': 'Field crew site report', 'incident.open': 'Incident opened',
};

/** The alert's trail in the audit log, and where each row is sealed on the blockchain. */
export function ProofPanel({ keys, max = 5 }: { keys: string[]; max?: number }) {
  const { theme } = useUnistyles();
  const q = useQuery({ queryKey: ['ledger', 'proof', keys.join(',')], queryFn: () => explainApi.proof(keys), enabled: keys.length > 0, refetchInterval: 15000 });
  const [check, setCheck] = useState<Record<number, string>>({});
  const verify = async (seq: number) => {
    setCheck((c) => ({ ...c, [seq]: 'checking on chain…' }));
    try {
      const r = await explainApi.verify(seq);
      const b = r.badge ?? (r as { state?: string; label?: string });
      setCheck((c) => ({ ...c, [seq]: `${b.state === 'green' ? '✓' : b.state === 'red' ? '✗' : '•'} ${b.label ?? ''}` }));
    } catch {
      setCheck((c) => ({ ...c, [seq]: 'could not reach the ledger' }));
    }
  };
  const items = (q.data?.items ?? []).slice(0, max);
  const qc = useQueryClient();
  const [sealing, setSealing] = useState<string | null>(null);
  const pending = items.some((r) => r.seal.state === 'pending');
  const seal = async () => {
    setSealing('sealing on the blockchain…');
    try {
      const r = await cyberDemoApi.anchorNow() as { anchored?: boolean; block?: number; from_seq?: number; to_seq?: number };
      setSealing(r.anchored ? `sealed rows ${r.from_seq}–${r.to_seq} in block #${r.block}; the other three orgs attested` : 'already up to date');
      void qc.invalidateQueries({ queryKey: ['ledger'] });
    } catch {
      setSealing('could not seal (ledger offline or no permission)');
    }
  };
  return (
    <View style={styles.proof} testID="proof-panel">
      <Text style={styles.h4}>⛓ Proof on the blockchain</Text>
      {!items.length ? <Text style={styles.meta}>{q.isPending ? 'Loading…' : 'No log rows for this yet.'}</Text> : null}
      {pending ? (
        <Pressable onPress={seal} style={styles.verify} testID="seal-now"><Text style={styles.verifyText}>Seal now (don't wait for the 5-minute checkpoint)</Text></Pressable>
      ) : null}
      {sealing ? <Text style={[styles.meta, { color: theme.rag.ok }]}>{sealing}</Text> : null}
      {items.map((r) => {
        const s = r.seal;
        const ok = s.state === 'sealed';
        return (
          <View key={r.seq} style={styles.proofRow}>
            <View style={[styles.dot, { backgroundColor: ok ? theme.rag.ok : s.state === 'pending' ? theme.gold.base : theme.rag.crit }]} />
            <View style={{ flex: 1, gap: 1 }}>
              <Text style={styles.cell}>{`${istTime(r.ts)}  ${ACTION_WORDS[r.action] ?? r.action.replace(/_/g, ' ').toLowerCase()}  ·  ${r.actor}`}</Text>
              <Text style={styles.mono} numberOfLines={1}>
                {ok ? `block #${s.block} · tx ${String(s.tx_hash).slice(0, 12)}… · ${s.attestations?.length ?? 0}/3 orgs attested` : s.state === 'pending' ? `waiting for the next seal (${s.note ?? ''})` : 'MISMATCH: the row changed after it was sealed'}
              </Text>
              {check[r.seq] ? <Text style={[styles.meta, { color: check[r.seq].startsWith('✓') ? theme.rag.ok : theme.colors.textDim }]}>{check[r.seq]}</Text> : null}
            </View>
            {ok ? <Pressable onPress={() => verify(r.seq)} style={styles.verify}><Text style={styles.verifyText}>Verify</Text></Pressable> : null}
          </View>
        );
      })}
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  proof: { gap: 6, padding: 10, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 6 },
  h4: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 14 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 18 },
  mono: { color: theme.gold.text, fontFamily: theme.font.mono, fontSize: 11 },
  proofRow: { flexDirection: 'row', gap: 8, alignItems: 'center', paddingVertical: 4 },
  dot: { width: 9, height: 9, borderRadius: 5 },
  verify: { paddingHorizontal: 8, paddingVertical: 4, borderWidth: 1, borderColor: theme.rag.ok, borderRadius: 4 },
  verifyText: { color: theme.rag.ok, fontFamily: theme.font.sansMedium, fontSize: 11 },
}));
