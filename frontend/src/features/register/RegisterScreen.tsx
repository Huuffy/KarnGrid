/**
 * S31 Asset register: all hardware on the four target domains plus the grid. Filter by target
 * (sidebar), flags and text; open a device for its CVEs, crew and provenance; isolate it (L1-L4, preview first,
 * step-up, two-person above the criticality threshold, reversible). Pending and active isolations sit alongside.
 */
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Platform, Pressable, ScrollView, Text, TextInput, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { FilterPick } from '../../components/ui/FilterPick';
import { Panel } from '../../components/ui/Panel';
import { withStepUp } from '../../components/ui/StepUp';
import { isolationApi, registerApi, type Isolation, type RegisterRow, type SiteCause } from '../../lib/api/register';
import { useSession } from '../../stores/session';
import { IsolationImpact } from './IsolationImpact';
import { TARGETS, domainParam, targetInfo, useTarget } from '../../stores/target';

const FLAGS: Array<[string, string]> = [
  ['kev', 'Known-exploited CVE'], ['has_cves', 'Has CVEs'], ['exposed', 'Internet-exposed'], ['default_creds', 'Default credentials'],
  ['unsigned_fw', 'Unsigned firmware'], ['eol', 'End of life'], ['prior_ref', 'Prior-reference country'], ['vendor_remote', 'Vendor remote access'],
  ['live', 'Live telemetry'],
];
const PAGE = 50;
const n = (x: number | undefined | null) => (x == null ? '–' : x.toLocaleString('en-IN'));
const errText = (e: unknown) => (e as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
const hue = (d: string) => TARGETS.find((t) => t.key === d)?.hue ?? '#6B675E';

function Chip({ on, label, onPress, color }: { on: boolean; label: string; onPress: () => void; color?: string }) {
  return (
    <Pressable onPress={onPress} accessibilityRole="button" aria-pressed={on} style={[styles.chip, on && { borderColor: color ?? '#D4AF37', backgroundColor: 'rgba(212,175,55,0.08)' }]}>
      <Text style={styles.chipText}>{label}</Text>
    </Pressable>
  );
}

function IsoBadge({ v }: { v: string | null }) {
  if (!v) return <Text style={styles.cellDim}>–</Text>;
  if (v === 'unavailable') return <Text style={styles.cellDim}>n/a</Text>;
  return <Text style={[styles.badge, { backgroundColor: '#E5484D' }]}>{`isolated ${v}`}</Text>;
}

export function IsolatePanel({ id, onDone }: { id: string; onDone?: () => void }) {
  const can = useSession((s) => s.user?.permissions.includes('device:isolate'));
  const me = useSession((s) => s.user?.username);
  const canOverride = useSession((s) => s.user?.permissions.includes('isolation:override'));
  const pv = useQuery({ queryKey: ['isolation', 'preview', id], queryFn: () => isolationApi.preview(id) });
  const [level, setLevel] = useState('L1');
  const [reason, setReason] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const qc = useQueryClient();
  const go = useMutation({
    mutationFn: () => withStepUp(() => isolationApi.request({ device_id: id, level, reason })),
    onSuccess: (r) => {
      setMsg(r.state === 'pending_approval' ? `${r.id}: waiting for a second operator to approve (criticality ${r.criticality})` : `${r.id}: ${r.level} active`);
      qc.invalidateQueries({ queryKey: ['isolation'] });
      qc.invalidateQueries({ queryKey: ['register'] });
      onDone?.();
    },
    onError: (e) => setMsg(`Not isolated: ${JSON.stringify(errText(e) ?? 'failed')}`),
  });
  if (pv.isPending) return <Text style={styles.meta}>Loading isolation preview…</Text>;
  if (pv.isError || !pv.data) return <Text style={styles.meta}>Isolation preview unavailable (incidents service).</Text>;
  const p = pv.data;
  const L = p.levels[level];
  const cur = p.current as (null | { id: string; level: string; state: string; requested_by: string; release_due: number | null; ts_active?: number | null });
  const decide = async (label: string, fn: () => Promise<Isolation>) => {
    try {
      const r = await withStepUp(fn);
      setMsg(`${label}: ${r.id} is now ${r.state.replace('_', ' ')}`);
    } catch (e) {
      setMsg(`${label} failed: ${JSON.stringify(errText(e) ?? 'error')}`);
    }
    qc.invalidateQueries({ queryKey: ['isolation'] });
    qc.invalidateQueries({ queryKey: ['register'] });
  };
  const ready = can && reason.trim().length >= 3 && !go.isPending;
  return (
    <View style={styles.iso} testID="isolate-panel">
      <Text style={styles.h3}>{`Isolate ${id}`}</Text>
      <Text style={styles.warn}>{`What happens: ${p.safety_note}`}</Text>
      <Text style={styles.meta}>
        {`Connected to ${p.connected.links} other device${p.connected.links === 1 ? '' : 's'}.`}
        {p.two_person ? ' This is a critical device, so a second operator must approve before it takes effect.' : ''}
      </Text>
      <IsolationImpact id={id} level={cur ? cur.level : level} />
      {cur ? (
        <View style={{ gap: 8 }}>
          <Text style={styles.cell}>
            {cur.state === 'active'
              ? `Isolated now at ${cur.level} (${cur.id})${cur.ts_active ? ` for ${Math.max(1, Math.round((Date.now() / 1000 - cur.ts_active) / 60))} min` : ''}. It stays isolated until the field team reports from site that it is clean, or an administrator releases it.`
              : `Isolation ${cur.level} requested by ${cur.requested_by} is waiting for a second operator (${cur.id}).`}
          </Text>
          <View style={styles.row}>

            {cur.state === 'pending_approval' && can && cur.requested_by !== me ? (
              <>
                <Pressable style={styles.btnDanger} onPress={() => decide('Approve', () => isolationApi.approve(cur.id))} testID="approve-btn">
                  <Text style={styles.btnText}>Approve isolation</Text>
                </Pressable>
                <Pressable style={styles.btn} onPress={() => decide('Reject', () => isolationApi.reject(cur.id, 'rejected from the device panel'))}>
                  <Text style={styles.btnText}>Reject</Text>
                </Pressable>
              </>
            ) : null}
            {cur.state === 'pending_approval' && cur.requested_by === me ? <Text style={styles.meta}>You requested it; another operator must approve.</Text> : null}
          </View>
          {cur.state === 'active' ? <SiteReportForm iid={cur.id} /> : null}
          {cur.state === 'active' && canOverride ? <AdminRelease iid={cur.id} onDone={(m) => setMsg(m)} /> : null}
        </View>
      ) : (
        <>
          <Text style={styles.meta}>Choose how hard to cut it off (least disruptive first):</Text>
          <View style={styles.row}>
            {Object.entries(p.levels).map(([k, v]) => (
              <Chip key={k} on={level === k} label={`${k} ${LEVEL_WORDS[k] ?? v.name}`} onPress={() => setLevel(k)} />
            ))}
          </View>
          {L ? (
            <Text style={styles.meta}>
              {`${L.action} Its data reaching us: ${L.telemetry}. Commands to it: ${L.commands}. An attacker moving through it: ${L.lateral_movement}.`}
            </Text>
          ) : null}
          <View style={styles.row}>
            <TextInput style={[styles.input, { flex: 1, minWidth: 220 }]} placeholder="Why are you isolating it? (saved in the audit log)" placeholderTextColor="#6B675E"
              value={reason} onChangeText={setReason} testID="isolate-reason" />
          </View>
          <Pressable disabled={!ready} onPress={() => go.mutate()} style={[styles.btnDanger, !ready && { opacity: 0.4 }]}
            accessibilityRole="button" testID="isolate-btn">
            <Text style={styles.btnText}>
              {!can ? 'Your role cannot isolate devices' : reason.trim().length < 3 ? 'Write a reason to isolate' : `Isolate at ${level} (you will confirm your identity)`}
            </Text>
          </Pressable>
        </>
      )}
      {msg ? <Text style={styles.meta} role="status">{msg}</Text> : null}
    </View>
  );
}

const CAUSES: Array<[SiteCause, string]> = [
  ['attack_confirmed', 'Attack confirmed'], ['false_alarm', 'False alarm'], ['equipment_fault', 'Equipment fault'], ['inconclusive', 'Inconclusive'],
];

/** The field / remote team's report from site. Only "verified clean" releases the isolation; the downtime is recorded. */
export function SiteReportForm({ iid }: { iid: string }) {
  const can = useSession((s) => s.user?.permissions.includes('isolation:report'));
  const qc = useQueryClient();
  const [cause, setCause] = useState<SiteCause>('inconclusive');
  const [findings, setFindings] = useState('');
  const [actions, setActions] = useState('');
  const [clean, setClean] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const hist = useQuery({ queryKey: ['isolation', 'one', iid], queryFn: () => isolationApi.get(iid) });
  const send = useMutation({
    mutationFn: () => isolationApi.siteReport(iid, { cause, findings, actions_taken: actions, verified_clean: clean }),
    onSuccess: (r) => {
      const last = r.site_reports[r.site_reports.length - 1];
      setMsg(r.state === 'released'
        ? `Released on the site report. It was isolated for ${last?.downtime_s ? Math.round(last.downtime_s / 60) : 0} min.`
        : 'Report saved. The device stays isolated.');
      setFindings(''); setActions('');
      qc.invalidateQueries({ queryKey: ['isolation'] });
      qc.invalidateQueries({ queryKey: ['register'] });
    },
    onError: (e) => setMsg(`Report not saved: ${JSON.stringify(errText(e) ?? 'error')}`),
  });
  const ready = can && findings.trim().length >= 10 && !send.isPending;
  return (
    <View style={styles.report} testID="site-report">
      <Text style={styles.h3}>Site report from the field team</Text>
      {(hist.data?.site_reports ?? []).map((r) => (
        <Text key={r.report_id} style={styles.meta}>
          {`${new Date(r.ts * 1000).toLocaleString()} ${r.reporter}: ${CAUSES.find((c) => c[0] === r.cause)?.[1]}. ${r.findings}${r.actions_taken ? ` Done: ${r.actions_taken}.` : ''} ${r.outcome === 'released' ? 'Released.' : 'Kept isolated.'}`}
        </Text>
      ))}
      {!can ? <Text style={styles.meta}>The field team files this from site; your role can read it.</Text> : (
        <>
          <Text style={styles.meta}>What did you find?</Text>
          <View style={styles.row}>
            {CAUSES.map(([k, l]) => <Chip key={k} on={cause === k} label={l} onPress={() => setCause(k)} />)}
          </View>
          <TextInput style={[styles.input, { minHeight: 56 }]} multiline placeholder="Findings on site (at least a sentence)" placeholderTextColor="#6B675E"
            value={findings} onChangeText={setFindings} testID="report-findings" />
          <TextInput style={styles.input} placeholder="What you did (reimaged, replaced, credentials changed…)" placeholderTextColor="#6B675E"
            value={actions} onChangeText={setActions} />
          <Pressable onPress={() => setClean(!clean)} style={styles.row} accessibilityRole="checkbox" aria-checked={clean} testID="report-clean">
            <View style={[styles.box, clean && styles.boxOn]} />
            <Text style={styles.cell}>I verified on site that the device is clean and safe to reconnect</Text>
          </Pressable>
          <Pressable disabled={!ready} onPress={() => send.mutate()} style={[clean ? styles.btnGold : styles.btn, !ready && { opacity: 0.4 }]} testID="report-send">
            <Text style={clean ? styles.btnGoldText : styles.btnText}>{clean ? 'File report and release the device' : 'File report, keep it isolated'}</Text>
          </Pressable>
        </>
      )}
      {msg ? <Text style={styles.meta} role="status">{msg}</Text> : null}
    </View>
  );
}

/** Administrator release without a site report: written reason, identity check, recorded as an override. */
function AdminRelease({ iid, onDone }: { iid: string; onDone: (msg: string) => void }) {
  const qc = useQueryClient();
  const [reason, setReason] = useState('');
  const ok = reason.trim().length >= 10;
  const go = async () => {
    try {
      const r = await withStepUp(() => isolationApi.adminRelease(iid, reason.trim()));
      const last = r.site_reports[r.site_reports.length - 1];
      onDone(`Released by administrator after ${last?.downtime_s ? Math.round(last.downtime_s / 60) : 0} min isolated. Recorded as an override.`);
      qc.invalidateQueries({ queryKey: ['isolation'] });
      qc.invalidateQueries({ queryKey: ['register'] });
    } catch (e) {
      onDone(`Not released: ${JSON.stringify(errText(e) ?? 'error')}`);
    }
  };
  return (
    <View style={styles.report} testID="admin-release">
      <Text style={styles.h3}>Administrator release</Text>
      <Text style={styles.meta}>For a confirmed false alarm or an urgent restore before the crew reports. Your reason is saved in the audit log.</Text>
      <TextInput style={styles.input} placeholder="Why release now (at least 10 characters)" placeholderTextColor="#6B675E" value={reason} onChangeText={setReason} testID="admin-reason" />
      <Pressable disabled={!ok} onPress={go} style={[styles.btn, !ok && { opacity: 0.4 }]} testID="admin-release-btn">
        <Text style={styles.btnText}>Release now (administrator, you will confirm your identity)</Text>
      </Pressable>
    </View>
  );
}

const LEVEL_WORDS: Record<string, string> = {
  L1: 'Cut its access', L2: 'Block it on the network', L3: 'Block commands, keep monitoring', L4: 'Send a crew to disconnect',
};

function Detail({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ['register', 'one', id], queryFn: () => registerApi.one(id) });
  if (q.isPending) return <Panel title={id} loading skeletonHeight={400} />;
  if (q.isError || !q.data) return <Panel title={id} error />;
  const d = q.data.device;
  const facts: Array<[string, unknown]> = [
    ['Class', d.class], ['Site', `${d.site_type} ${d.site_id}`], ['Area', `${d.sldc_code} · ${d.region}`], ['Location', `${Number(d.lat).toFixed(4)}, ${Number(d.lon).toFixed(4)}`],
    ['Make / model', `${d.vendor ?? '–'} ${d.model ?? ''}`], ['Firmware', `${d.firmware_version ?? '–'}${d.firmware_signed === false ? ' (unsigned)' : ''}`],
    ['Patch lag', d.patch_lag_days != null ? `${d.patch_lag_days} days` : '–'], ['Purdue / zone', `${d.purdue_level ?? '–'} / ${d.network_zone ?? '–'}`],
    ['Protocols', d.protocols], ['Criticality', d.criticality], ['Internet-exposed', d.internet_exposed ? 'yes' : 'no'],
    ['Default credentials', d.default_creds_changed === false ? 'still set' : 'changed'], ['Origin', `${d.country_of_origin ?? '–'}${d.prior_reference_country ? ' (prior-reference country)' : ''}`],
    ['IEC 62443 / SBOM', `${d.iec62443_certified ? 'certified' : 'no'} / ${d.sbom_available ? 'yes' : 'no'}`], ['Crew', q.data.crew ? `${q.data.crew.crew_id} (${q.data.crew.org_unit_id})` : '–'],
    ['Isolation', d.isolation ?? 'none'],
  ];
  return (
    <Panel title={`${d.device_id}${d.name ? ' · ' + d.name : ''}`} systemBar={{ label: targetInfo(d.domain as never).short.toUpperCase(), color: hue(d.domain) }}
      aside={<Pressable onPress={onClose} accessibilityRole="button"><Text style={styles.link}>Close</Text></Pressable>} testID="register-detail">
      <ScrollView style={{ maxHeight: 760 }} contentContainerStyle={styles.detailBody}>
        {facts.map(([k, v]) => (
          <View key={k} style={styles.fact}>
            <Text style={styles.factK}>{k}</Text>
            <Text style={styles.factV}>{String(v ?? '–')}</Text>
          </View>
        ))}
        <Text style={styles.h3}>{`CVEs (${q.data.cves.length})`}</Text>
        {q.data.cves.slice(0, 12).map((c) => (
          <Text key={c.cve} style={styles.mono}>{`${c.kev ? 'KEV ' : ''}${c.cve}  CVSS ${c.cvss_v3_base ?? '–'}  ${c.advisory_id}`}</Text>
        ))}
        <IsolatePanel id={d.device_id} onDone={() => q.refetch()} />
        <Text style={styles.h3}>Provenance</Text>
        {Object.entries(q.data.provenance).map(([k, v]) => (
          <Text key={k} style={styles.meta}>{`${k}: ${v}`}</Text>
        ))}
      </ScrollView>
    </Panel>
  );
}

function Isolations() {
  const me = useSession((s) => s.user?.username);
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['isolation', 'list'], queryFn: () => isolationApi.list(), refetchInterval: 10_000 });
  const [msg, setMsg] = useState<string | null>(null);
  const [openReport, setOpenReport] = useState<string | null>(null);
  const act = async (fn: () => Promise<Isolation>, label: string) => {
    try {
      const r = await withStepUp(fn);
      setMsg(`${label}: ${r.id} ${r.state}`);
    } catch (e) {
      setMsg(`${label}: ${JSON.stringify(errText(e) ?? 'failed')}`);
    }
    qc.invalidateQueries({ queryKey: ['isolation'] });
    qc.invalidateQueries({ queryKey: ['register'] });
  };
  const rows = (q.data ?? []).filter((r) => r.state === 'pending_approval' || r.state === 'active' || Date.now() / 1000 - r.ts_requested < 86400);
  return (
    <Panel title="Isolations" provenanceDetail="operator-approved, released only by a site report" testID="isolations">
      <View style={styles.detailBody}>
        {q.isError ? <Text style={styles.meta}>Isolation service unavailable.</Text> : null}
        {rows.length === 0 ? <Text style={styles.meta}>No isolations in the last 24 h.</Text> : null}
        {rows.map((r) => (
          <View key={r.id} style={styles.isoRow}>
            <Text style={styles.cell}>{`${r.id} · ${r.device_id} · ${r.level} · ${r.state.replace('_', ' ')}`}</Text>
            <Text style={styles.meta}>
              {`${r.reason} — by ${r.requested_by}${r.approved_by && r.approved_by !== r.requested_by ? `, approved by ${r.approved_by}` : ''}${r.state === 'active' ? '. Waiting for the site report from the field team.' : ''}`}
            </Text>
            <View style={styles.row}>
              {r.state === 'pending_approval' && r.requested_by !== me ? (
                <>
                  <Pressable style={styles.btn} onPress={() => act(() => isolationApi.approve(r.id), 'Approve')}><Text style={styles.btnText}>Approve</Text></Pressable>
                  <Pressable style={styles.btn} onPress={() => act(() => isolationApi.reject(r.id, 'rejected'), 'Reject')}><Text style={styles.btnText}>Reject</Text></Pressable>
                </>
              ) : null}
              {r.state === 'pending_approval' && r.requested_by === me ? <Text style={styles.meta}>Waiting for a second operator.</Text> : null}
              {r.state === 'active' ? (
                <Pressable style={styles.btn} onPress={() => setOpenReport(openReport === r.id ? null : r.id)}><Text style={styles.btnText}>{openReport === r.id ? 'Close site report' : 'Site report'}</Text></Pressable>
              ) : null}
            </View>
            {openReport === r.id && r.state === 'active' ? <SiteReportForm iid={r.id} /> : null}
          </View>
        ))}
        {msg ? <Text style={styles.meta}>{msg}</Text> : null}
      </View>
    </Panel>
  );
}

export function RegisterScreen() {
  const target = useTarget((s) => s.target);
  const dom = domainParam(target);
  const [flags, setFlags] = useState<string[]>([]);
  const [text, setText] = useState('');
  const [query, setQuery] = useState('');
  const [sort, setSort] = useState('criticality');
  const [page, setPage] = useState(0);
  const [sel, setSel] = useState<string | null>(null);
  // one filter per column (null = all); the Target column overrides the sidebar focus
  const [cf, setCf] = useState<Record<string, string | null>>({});
  const setF = (k: string, v: string | null) => { setPage(0); setCf((x) => ({ ...x, [k]: v })); };
  const colDom = cf.target ?? dom;
  const facets = useQuery({ queryKey: ['register', 'facets', target], queryFn: () => registerApi.facets(dom), staleTime: 60_000 });
  const opts = useQuery({ queryKey: ['register', 'options', colDom], queryFn: () => registerApi.options(colDom), staleTime: 10 * 60_000 });
  const cves = cf.cves;
  const colFlags = [...flags, ...(cf.exposure ? [cf.exposure] : []), ...(cves === 'kev' ? ['kev'] : [])];
  const params = {
    domain: colDom, q: (cf.device ?? query) || undefined, flag: [...new Set(colFlags)], sort, limit: PAGE, offset: page * PAGE,
    class: cf.class ?? undefined, sldc: cf.area ?? undefined, vendor: cf.vendor ?? undefined, model: cf.model ?? undefined,
    min_cves: cves === '0' ? 0 : cves === '1' ? 1 : cves === '10' ? 10 : cves === '50' ? 50 : undefined,
    max_cves: cves === '0' ? 0 : undefined, crit: cf.crit ? Number(cf.crit) : undefined, isolated: cf.isolation === 'isolated' || undefined,
  };
  const activeFilters = Object.values(cf).filter((v) => v != null).length;
  const list = useQuery({ queryKey: ['register', 'list', params], queryFn: () => registerApi.list(params), placeholderData: (p) => p });
  const toggle = (f: string) => {
    setPage(0);
    setFlags((x) => (x.includes(f) ? x.filter((y) => y !== f) : [...x, f]));
  };
  const exportCsv = async () => {
    const { limit: _l, offset: _o, sort: _s, ...filters } = params;
    void _l; void _o; void _s;
    const csv = await registerApi.exportCsv(filters);
    if (Platform.OS === 'web') {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
      a.download = 'karna_asset_register.csv';
      a.click();
    }
  };
  const doms = Object.entries(facets.data?.domains ?? {}).sort((a, b) => b[1].n - a[1].n);
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="register">
      <Text style={styles.h1} role="heading" aria-level={1}>{target === 'all' ? 'Asset register' : `Asset register: ${targetInfo(target).label}`}</Text>
      <Text style={styles.meta}>
        Every device on the four targets and the grid. Locations are real sites (OpenStreetMap, CEA); make and model come from real CSAF
        advisories; firmware, ports and credentials are simulated. Choose a target in the sidebar to focus.
      </Text>
      <View style={styles.tiles}>
        {facets.isPending ? <Text style={styles.meta}>Counting assets…</Text> : null}
        {doms.map(([d, f]) => (
          <View key={d} style={[styles.tile, { borderTopColor: hue(d) }]}>
            <Text style={styles.tileT}>{facets.data?.labels[d] ?? d}</Text>
            <Text style={styles.big}>{n(f.n)}</Text>
            <Text style={styles.meta}>{`${n(f.live)} live · ${n(f.with_cves)} with CVEs`}</Text>
            <Text style={styles.meta}>{`${n(f.exposed)} exposed · ${n(f.default_creds)} default creds`}</Text>
          </View>
        ))}
        {facets.data ? (
          <View style={[styles.tile, { borderTopColor: '#E5484D' }]}>
            <Text style={styles.tileT}>Known-exploited / isolated</Text>
            <Text style={styles.big}>{`${n(facets.data.kev_devices)} / ${n(facets.data.isolated)}`}</Text>
            <Text style={styles.meta}>devices with a CISA KEV CVE / under isolation now</Text>
          </View>
        ) : null}
      </View>
      <View style={styles.row}>
        <TextInput style={[styles.input, { minWidth: 260, flex: 1 }]} placeholder="Search id, name, vendor, model, site" placeholderTextColor="#5F7A99"
          value={text} onChangeText={setText} onSubmitEditing={() => { setPage(0); setQuery(text.trim()); }} testID="register-search" />
        {(['criticality', 'cves', 'patch_lag'] as const).map((s) => (
          <Chip key={s} on={sort === s} label={`Sort: ${s.replace('_', ' ')}`} onPress={() => setSort(s)} />
        ))}
        <Pressable style={styles.btn} onPress={exportCsv} accessibilityRole="button"><Text style={styles.btnText}>Export CSV (audited)</Text></Pressable>
      </View>
      <View style={styles.row}>
        {FLAGS.map(([f, label]) => (
          <Chip key={f} on={flags.includes(f)} label={label} onPress={() => toggle(f)} color="#F2A900" />
        ))}
      </View>
      <View style={styles.split}>
        <View style={{ flex: 3, minWidth: 0 }}>
          <Panel title={list.data ? `${n(list.data.total)} assets` : 'Assets'} testID="register-table">
            <ScrollView horizontal>
              <View>
                <View style={[styles.tr, styles.th]}>
                  {['Target', 'Device', 'Class', 'Area', 'Make / model', 'CVEs', 'Exposure', 'Crit', 'Isolation'].map((h, i) => (
                    <Text key={h} style={[styles.thText, { width: COLW[i] }]}>{h}</Text>
                  ))}
                </View>
                <View style={[styles.tr, styles.filterRow]} testID="register-filters">
                  <FilterPick label="Target" width={COLW[0] - 6} value={cf.target ?? null} onChange={(v) => setF('target', v)} testID="f-target"
                    options={TARGETS.filter((x) => x.key !== 'all').map((x) => ({ value: x.key, label: x.short }))} />
                  <FilterPick label="Device" width={COLW[1] - 6} value={cf.device ?? null} onChange={(v) => setF('device', v)} testID="f-device"
                    freeText="Device id or name contains…" options={[]} />
                  <FilterPick label="Class" width={COLW[2] - 6} value={cf.class ?? null} onChange={(v) => setF('class', v)} testID="f-class"
                    options={(opts.data?.classes ?? []).map((o) => ({ value: o.value, label: o.value.replace(/_/g, ' '), n: o.n }))} />
                  <FilterPick label="Area" width={COLW[3] - 6} value={cf.area ?? null} onChange={(v) => setF('area', v)} testID="f-area"
                    options={(opts.data?.areas ?? []).map((o) => ({ value: o.value, label: `${o.value} · ${o.region}`, n: o.n }))} />
                  <FilterPick label="Make" width={COLW[4] - 6} value={cf.vendor ?? cf.model ?? null} testID="f-make"
                    onChange={(v) => { const isVendor = v == null || (opts.data?.vendors ?? []).some((o) => o.value === v); setPage(0);
                      setCf((x) => ({ ...x, vendor: isVendor ? v : null, model: isVendor ? null : v })); }}
                    freeText="Vendor, or type a model and press Enter" options={(opts.data?.vendors ?? []).map((o) => ({ value: o.value, n: o.n }))} />
                  <FilterPick label="CVEs" width={COLW[5] - 6} value={cf.cves ?? null} onChange={(v) => setF('cves', v)} testID="f-cves"
                    options={[{ value: 'kev', label: 'Known-exploited (KEV)' }, { value: '1', label: '1 or more' }, { value: '10', label: '10 or more' },
                      { value: '50', label: '50 or more' }, { value: '0', label: 'None' }]} />
                  <FilterPick label="Exposure" width={COLW[6] - 6} value={cf.exposure ?? null} onChange={(v) => setF('exposure', v)} testID="f-exposure"
                    options={FLAGS.filter(([f]) => !['kev', 'has_cves', 'live'].includes(f)).map(([f, l]) => ({ value: f, label: l }))} />
                  <FilterPick label="Criticality" width={COLW[7] + 20} value={cf.crit ?? null} onChange={(v) => setF('crit', v)} testID="f-crit"
                    options={(opts.data?.criticality ?? []).sort((a, b) => b.value - a.value).map((o) => ({ value: String(o.value), n: o.n }))} />
                  <FilterPick label="Isolation" width={COLW[8] - 26} value={cf.isolation ?? null} onChange={(v) => setF('isolation', v)} testID="f-isolation"
                    options={[{ value: 'isolated', label: 'Isolated now' }]} />
                </View>
                {activeFilters ? (
                  <Pressable onPress={() => { setPage(0); setCf({}); }} style={styles.clearRow} accessibilityRole="button" testID="f-clear">
                    <Text style={styles.clearText}>{`Clear ${activeFilters} column filter${activeFilters === 1 ? '' : 's'}`}</Text>
                  </Pressable>
                ) : null}
                {list.isError ? <Text style={styles.meta}>Register unavailable.</Text> : null}
                {(list.data?.items ?? []).map((r: RegisterRow) => (
                  <Pressable key={r.device_id} onPress={() => setSel(r.device_id)} style={[styles.tr, sel === r.device_id && styles.trSel]} testID={`reg-${r.device_id}`}>
                    <View style={{ width: COLW[0], flexDirection: 'row', alignItems: 'center', gap: 6 }}>
                      <View style={[styles.dot, { backgroundColor: hue(r.domain) }]} />
                      <Text style={styles.cell}>{targetInfo(r.domain as never).short}</Text>
                    </View>
                    <Text style={[styles.mono, { width: COLW[1] }]}>{r.device_id}</Text>
                    <Text style={[styles.cell, { width: COLW[2] }]}>{r.class.replace(/_/g, ' ')}</Text>
                    <Text style={[styles.cell, { width: COLW[3] }]}>{`${r.sldc_code} · ${r.region}`}</Text>
                    <Text style={[styles.cell, { width: COLW[4] }]} numberOfLines={1}>{`${r.vendor ?? '–'} ${r.model ?? ''}`}</Text>
                    <Text style={[styles.cell, { width: COLW[5] }, r.kev && styles.bad]}>{`${r.cve_count}${r.kev ? ' · KEV' : ''}`}</Text>
                    <Text style={[styles.cell, { width: COLW[6] }]}>
                      {[r.internet_exposed ? 'internet' : null, r.default_creds_changed === false ? 'default creds' : null].filter(Boolean).join(', ') || '–'}
                    </Text>
                    <Text style={[styles.cell, { width: COLW[7] }]}>{r.criticality}</Text>
                    <View style={{ width: COLW[8] }}><IsoBadge v={r.isolation} /></View>
                  </Pressable>
                ))}
              </View>
            </ScrollView>
            <View style={[styles.row, { padding: 10 }]}>
              <Pressable disabled={page === 0} onPress={() => setPage((p) => p - 1)} style={[styles.btn, page === 0 && { opacity: 0.4 }]}><Text style={styles.btnText}>Previous</Text></Pressable>
              <Text style={styles.meta}>{`Page ${page + 1} of ${Math.max(1, Math.ceil((list.data?.total ?? 0) / PAGE))}`}</Text>
              <Pressable disabled={(page + 1) * PAGE >= (list.data?.total ?? 0)} onPress={() => setPage((p) => p + 1)} style={styles.btn}><Text style={styles.btnText}>Next</Text></Pressable>
            </View>
          </Panel>
        </View>
        <View style={{ flex: 2, minWidth: 0, gap: 12 }}>
          {sel ? <Detail id={sel} onClose={() => setSel(null)} /> : <Panel title="Device"><Text style={[styles.meta, { padding: 14 }]}>Select an asset for its details, CVEs and isolation.</Text></Panel>}
          <Isolations />
        </View>
      </View>
    </ScrollView>
  );
}

const COLW = [80, 190, 150, 100, 200, 100, 150, 64, 110];

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  filterRow: { gap: 6, paddingVertical: 6, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  clearRow: { paddingVertical: 6, paddingHorizontal: 10 },
  clearText: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  content: { paddingHorizontal: { xs: 16, xl: 28 }, paddingVertical: 24, gap: 18 },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 26, xl: 32 } },
  h3: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 14, marginTop: 8 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  warn: { color: theme.rag.warn, fontFamily: theme.font.sansMedium, fontSize: 12 },
  bad: { color: theme.rag.crit },
  tiles: { flexDirection: 'row', flexWrap: 'wrap', borderTopWidth: 1, borderBottomWidth: 1, borderColor: theme.colors.rule },
  tile: { minWidth: 190, flexGrow: 1, flexBasis: 0, paddingVertical: 14, paddingHorizontal: 16, gap: 3, borderRightWidth: 1, borderRightColor: theme.colors.rule, borderTopWidth: 3, borderTopColor: 'transparent' },
  tileT: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 12 },
  big: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 26, fontVariant: ['tabular-nums'] },
  row: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, alignItems: 'center' },
  split: { flexDirection: { xs: 'column', xl: 'row' }, gap: 12, alignItems: 'flex-start' },
  chip: { minHeight: 32, paddingHorizontal: 10, justifyContent: 'center', borderRadius: 16, borderWidth: 1, borderColor: theme.colors.rule },
  chipText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  input: { minHeight: 36, paddingHorizontal: 10, borderRadius: theme.radius.tile, borderWidth: 1, borderColor: theme.colors.rule, color: theme.colors.text, fontFamily: theme.font.sans, backgroundColor: theme.colors.well },
  btn: { minHeight: 34, paddingHorizontal: 12, justifyContent: 'center', borderRadius: theme.radius.tile, backgroundColor: theme.colors.well, borderWidth: 1, borderColor: theme.colors.rule },
  btnDanger: { minHeight: 38, paddingHorizontal: 14, justifyContent: 'center', alignItems: 'center', borderRadius: theme.radius.tile, backgroundColor: '#A8322F' },
  btnText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  link: { color: theme.focus, fontFamily: theme.font.sansMedium, fontSize: 13 },
  tr: { flexDirection: 'row', alignItems: 'center', minHeight: 34, paddingHorizontal: 10, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  trSel: { backgroundColor: theme.colors.well },
  th: { minHeight: 30 },
  thText: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 12 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 12 },
  cellDim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  mono: { color: theme.colors.text, fontFamily: theme.font.mono, fontSize: 12 },
  dot: { width: 8, height: 8, borderRadius: 4 },
  badge: { color: '#FFFFFF', fontFamily: theme.font.sansMedium, fontSize: 11, paddingHorizontal: 6, paddingVertical: 2, borderRadius: 3, alignSelf: 'flex-start' },
  detailBody: { padding: 14, gap: 6 },
  fact: { flexDirection: 'row', gap: 10 },
  factK: { width: 130, color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  factV: { flex: 1, color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 12 },
  iso: { marginTop: 10, padding: 12, gap: 8, borderRadius: theme.radius.tile, borderWidth: 1, borderColor: '#A8322F' },
  report: { marginTop: 6, padding: 12, gap: 8, borderRadius: theme.radius.tile, borderWidth: 1, borderColor: theme.gold.deep },
  box: { width: 18, height: 18, borderWidth: 1, borderColor: theme.colors.textDim, borderRadius: 2 },
  boxOn: { backgroundColor: theme.gold.base, borderColor: theme.gold.base },
  btnGold: { minHeight: 36, paddingHorizontal: 14, justifyContent: 'center', alignItems: 'center', borderRadius: theme.radius.tile, backgroundColor: theme.gold.base },
  btnGoldText: { color: '#000000', fontFamily: theme.font.sansSemi, fontSize: 13 },
  isoRow: { gap: 4, paddingVertical: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
}));
