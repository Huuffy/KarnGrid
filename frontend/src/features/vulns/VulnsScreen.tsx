/**
 * Vulnerabilities and supply chain (S10 / S11): CVEs on our fleet from real vendor advisories (CISA ICS CSAF), with
 * KEV / EPSS / CERT-In advisories and the CEA 2021 patch SLA; a CVE opens its remediations and the affected devices
 * (each drills into the Grid passport). Vendors carry a supply-chain trust score; posture is grouped by device class.
 */
import { useQuery } from '@tanstack/react-query';
import { router } from 'expo-router';
import { useState } from 'react';
import { Pressable, ScrollView, Text, TextInput, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { http } from '../../lib/api/client';

interface Vuln {
  cve: string; n_devices: number; n_critical_assets: number; advisories: string[]; cvss: number | null; severity: string; epss: number | null;
  kev: boolean; certin_ciad: string[]; has_vendor_fix: boolean; cwes: string[];
  sla: { sla_days: number; due: string; state: string; rule: string; days_left: number } | null;
}
interface VulnDetail {
  cve: string; cvss: number | null; severity: string; cwes: string[]; epss: number | null; kev: boolean; kev_due_date: string | null;
  kev_required_action: string | null; kev_ransomware: string | null; certin_advised: boolean; has_vendor_fix: boolean;
  csaf: Array<{ advisory_id: string; cwe_name: string | null; cvss_v3_vector: string | null }>;
  remediations: Array<{ advisory_id: string; category: string; details: string; url: string | null }>;
  affected_devices_in_scope: Array<{ device_id: string; advisory_id: string; vex_status: string; sldc_code: string }>;
}
interface Summary {
  cves: number; devices_affected: number; devices_with_breached_sla: number; by_severity: Record<string, number>; by_sla_state: Record<string, number>;
  kev_cves: number; certin_advised_cves: number; kev_on_critical_assets: number; sla_policy: { source: string };
}
interface Vendor {
  vendor: string; devices: number; models: number; countries_of_origin: string[]; prior_reference_country: boolean; cve_instances: number;
  avg_patch_lag_days: number; shares: Record<string, number>; scorecard?: { score: number; band: string; prior_reference_penalty: number };
}

const api = {
  summary: async () => (await http.get<Summary>('/cyber/vulnerabilities/summary', { timeout: 60000 })).data,
  list: async (p: Record<string, unknown>) => (await http.get<{ total: number; items: Vuln[] }>('/cyber/vulnerabilities', { params: { limit: 200, ...p }, timeout: 60000 })).data,
  one: async (cve: string) => (await http.get<VulnDetail>(`/cyber/vulnerabilities/${cve}`, { timeout: 60000 })).data,
  vendors: async () => (await http.get<{ vendors: Vendor[]; formula: string }>('/cyber/vendors', { timeout: 60000 })).data,
  posture: async () => (await http.get<{ groups: Array<{ key: string; devices: number; avg_score: number; green: number; amber: number; red: number }> }>('/cyber/posture', { timeout: 60000 })).data,
};
const n = (x: number | null | undefined) => (x == null ? '–' : x.toLocaleString('en-IN'));
type Filter = { kev?: boolean; severity?: string; sla?: string; certin?: boolean; q?: string };

function Kpi({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <View style={styles.kpi}>
      <Text style={[styles.kpiValue, tone ? { color: tone } : null]}>{value}</Text>
      <Text style={styles.kpiLabel}>{label}</Text>
    </View>
  );
}

function Detail({ cve }: { cve: string }) {
  const { theme } = useUnistyles();
  const q = useQuery({ queryKey: ['vuln', cve], queryFn: () => api.one(cve), staleTime: 10 * 60_000 });
  const d = q.data;
  if (!d) return <Text style={styles.dim}>{q.isError ? 'Unavailable' : 'Loading…'}</Text>;
  return (
    <View style={styles.detail} testID="vuln-detail">
      <Text style={styles.h2}>{d.cve}</Text>
      <Text style={styles.meta}>{`CVSS ${d.cvss ?? '–'} ${d.severity} · EPSS ${d.epss != null ? (d.epss * 100).toFixed(1) + '%' : '–'} · ${d.cwes.join(', ')}${d.kev ? ` · CISA KEV (due ${d.kev_due_date}${d.kev_ransomware === 'Known' ? ', used by ransomware' : ''})` : ''}${d.certin_advised ? ' · CERT-In advisory' : ''}`}</Text>
      {d.kev_required_action ? <Text style={[styles.cell, { color: theme.rag.warn }]}>{d.kev_required_action}</Text> : null}
      <Text style={styles.h3}>Remediation (vendor advisories)</Text>
      {d.remediations.slice(0, 5).map((r, i) => <Text key={i} style={styles.meta}>{`${r.advisory_id} · ${r.category}: ${r.details.slice(0, 260)}`}</Text>)}
      <Text style={styles.h3}>{`Affected devices in your scope (${d.affected_devices_in_scope.length})`}</Text>
      <View style={styles.devs}>
        {d.affected_devices_in_scope.slice(0, 60).map((x) => (
          <Pressable key={x.device_id} onPress={() => router.push({ pathname: '/grid', params: { n: 'DEV:' + x.device_id, tab: 'exposure' } })} accessibilityRole="link">
            <Text style={styles.mono}>{`${x.device_id} (${x.sldc_code})`}</Text>
          </Pressable>
        ))}
      </View>
    </View>
  );
}

export function VulnsScreen() {
  const { theme } = useUnistyles();
  const [f, setF] = useState<Filter>({ kev: undefined });
  const [text, setText] = useState('');
  const [sel, setSel] = useState<string | null>(null);
  const sum = useQuery({ queryKey: ['vuln', 'summary'], queryFn: api.summary, staleTime: 10 * 60_000 });
  const list = useQuery({ queryKey: ['vuln', 'list', f], queryFn: () => api.list({ ...f }), staleTime: 5 * 60_000 });
  const vendors = useQuery({ queryKey: ['vendors'], queryFn: api.vendors, staleTime: 30 * 60_000 });
  const posture = useQuery({ queryKey: ['posture'], queryFn: api.posture, staleTime: 30 * 60_000 });
  const s = sum.data;
  const chip = (label: string, on: boolean, toggle: () => void) => (
    <Pressable key={label} onPress={toggle} style={[styles.chip, on && styles.chipOn]} accessibilityRole="button" aria-pressed={on}>
      <Text style={styles.chipText}>{label}</Text>
    </Pressable>
  );
  const sev = (x: string) => (x === 'critical' ? theme.rag.crit : x === 'high' ? theme.rag.warn : theme.colors.textDim);
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="vulns">
      <View style={{ gap: 2 }}>
        <Text style={styles.h1} role="heading" aria-level={1}>Vulnerabilities and supply chain</Text>
        <Text style={styles.dim}>{`CVEs on our devices, matched through real vendor advisories (CISA ICS CSAF) with CISA KEV, EPSS and CERT-In advisories. Patch deadlines follow ${s?.sla_policy.source ?? 'CEA 2021'}.`}</Text>
      </View>
      <View style={styles.kpis}>
        <Kpi label="CVEs on the fleet" value={n(s?.cves)} />
        <Kpi label="devices affected" value={n(s?.devices_affected)} />
        <Kpi label="past patch deadline" value={n(s?.devices_with_breached_sla)} tone={s?.devices_with_breached_sla ? theme.rag.crit : undefined} />
        <Kpi label="known exploited (KEV)" value={n(s?.kev_cves)} tone={s?.kev_cves ? theme.rag.crit : undefined} />
        <Kpi label="KEV on critical assets" value={n(s?.kev_on_critical_assets)} tone={s?.kev_on_critical_assets ? theme.rag.crit : undefined} />
        <Kpi label="CERT-In advised" value={n(s?.certin_advised_cves)} />
        <Kpi label="critical / high" value={s ? `${s.by_severity.critical ?? 0} / ${s.by_severity.high ?? 0}` : '–'} />
      </View>
      <View style={styles.filters}>
        {chip('Known exploited', !!f.kev, () => setF((x) => ({ ...x, kev: x.kev ? undefined : true })))}
        {chip('CERT-In advised', !!f.certin, () => setF((x) => ({ ...x, certin: x.certin ? undefined : true })))}
        {chip('Past deadline', f.sla === 'breached', () => setF((x) => ({ ...x, sla: x.sla === 'breached' ? undefined : 'breached' })))}
        {['critical', 'high', 'medium'].map((k) => chip(k[0].toUpperCase() + k.slice(1), f.severity === k, () => setF((x) => ({ ...x, severity: x.severity === k ? undefined : k }))))}
        <TextInput value={text} onChangeText={setText} onSubmitEditing={() => setF((x) => ({ ...x, q: text || undefined }))} placeholder="CVE, CWE or advisory, then Enter"
          placeholderTextColor="#8A8478" style={styles.search} accessibilityLabel="Search" />
      </View>
      <View style={styles.split}>
        <View style={styles.wide}>
          <View style={styles.blockHead}>
            <Text style={styles.h2}>CVEs, most urgent first</Text>
            <Text style={styles.dim}>{list.isLoading ? 'Loading…' : `${n(list.data?.total)} match`}</Text>
          </View>
          {(list.data?.items ?? []).slice(0, 120).map((v) => (
            <View key={v.cve}>
              <Pressable onPress={() => setSel(sel === v.cve ? null : v.cve)} style={[styles.row, sel === v.cve && styles.rowOn]} accessibilityRole="button" aria-expanded={sel === v.cve} testID="vuln-row">
                <Text style={[styles.mono, { width: 140 }]}>{v.cve}</Text>
                <Text style={[styles.sev, { color: sev(v.severity) }]}>{`${v.cvss ?? '–'}`}</Text>
                <View style={{ flex: 1, gap: 2, minWidth: 0 }}>
                  <Text style={styles.cell} numberOfLines={1}>
                    {`${v.kev ? 'Known exploited · ' : ''}${v.certin_ciad.length ? 'CERT-In · ' : ''}EPSS ${v.epss != null ? (v.epss * 100).toFixed(1) + '%' : '–'} · ${v.cwes.slice(0, 2).join(', ')}`}
                  </Text>
                  <Text style={styles.meta} numberOfLines={1}>{`${v.advisories.slice(0, 2).join(', ')}${v.has_vendor_fix ? ' · vendor fix available' : ' · no vendor fix'}${v.sla ? ` · ${v.sla.state === 'breached' ? `${Math.abs(v.sla.days_left)} days past deadline` : `${v.sla.days_left} days left`}` : ''}`}</Text>
                </View>
                <Text style={styles.num}>{n(v.n_devices)}</Text>
                <Text style={[styles.num, v.n_critical_assets ? { color: theme.rag.crit } : null]}>{n(v.n_critical_assets)}</Text>
              </Pressable>
              {sel === v.cve ? <Detail cve={v.cve} /> : null}
            </View>
          ))}
          <Text style={styles.meta}>Columns on the right: devices affected, of which critical assets.</Text>
        </View>
        <View style={styles.narrow}>
          <View style={styles.blockHead}>
            <Text style={styles.h2}>Vendors: supply-chain trust</Text>
            <Text style={styles.dim}>{vendors.data?.formula ?? 'Loading…'}</Text>
          </View>
          {(vendors.data?.vendors ?? []).slice(0, 14).map((v) => {
            const sc = v.scorecard?.score;
            return (
              <View key={v.vendor} style={styles.vrow}>
                <View style={{ flex: 1, gap: 1 }}>
                  <Text style={styles.cell} numberOfLines={1}>{v.vendor}</Text>
                  <Text style={styles.meta}>{`${n(v.devices)} devices · ${v.countries_of_origin.join(', ')}${v.prior_reference_country ? ' · prior-reference country' : ''} · patch lag ${Math.round(v.avg_patch_lag_days)} d · ${n(v.cve_instances)} CVE instances`}</Text>
                </View>
                {sc != null ? <Text style={[styles.num, { color: sc < 50 ? theme.rag.crit : sc < 70 ? theme.rag.warn : theme.rag.ok }]}>{sc.toFixed(0)}</Text> : null}
              </View>
            );
          })}
          <View style={[styles.blockHead, { marginTop: 18 }]}>
            <Text style={styles.h2}>Security posture by device class</Text>
            <Text style={styles.dim}>Share of devices green / amber / red on the posture checks</Text>
          </View>
          {(posture.data?.groups ?? []).map((g) => (
            <View key={g.key} style={styles.prow}>
              <Text style={[styles.meta, { width: 130 }]} numberOfLines={1}>{g.key.replace(/_/g, ' ')}</Text>
              <View style={styles.stack}>
                <View style={{ flex: g.red, backgroundColor: theme.rag.crit }} />
                <View style={{ flex: g.amber, backgroundColor: theme.rag.warn }} />
                <View style={{ flex: g.green, backgroundColor: theme.rag.ok }} />
              </View>
              <Text style={[styles.meta, { width: 70, textAlign: 'right' }]}>{n(g.devices)}</Text>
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
  h3: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 14, marginTop: 8 },
  dim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  mono: { color: theme.gold.text, fontFamily: theme.font.mono, fontSize: 12 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14 },
  kpis: { flexDirection: 'row', flexWrap: 'wrap', gap: { xs: 18, xl: 32 }, paddingVertical: 12, borderTopWidth: 1, borderBottomWidth: 1, borderColor: theme.colors.rule },
  kpi: { gap: 2, minWidth: 80 },
  kpiValue: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 20, xl: 26 }, fontVariant: ['tabular-nums'] },
  kpiLabel: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  filters: { flexDirection: 'row', flexWrap: 'wrap', gap: 6, alignItems: 'center' },
  chip: { paddingHorizontal: 10, paddingVertical: 5, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 14 },
  chipOn: { borderColor: theme.gold.base, backgroundColor: theme.colors.well },
  chipText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  search: { minWidth: 260, flexGrow: 1, color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13, borderWidth: 1, borderColor: theme.colors.rule, paddingHorizontal: 10, paddingVertical: 6, backgroundColor: theme.colors.panel },
  split: { flexDirection: { xs: 'column', xl: 'row' }, gap: 28 },
  wide: { flex: 3, minWidth: 0 },
  narrow: { flex: 2, minWidth: 0 },
  blockHead: { gap: 2, paddingBottom: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  row: { flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  rowOn: { backgroundColor: theme.colors.well },
  sev: { width: 40, fontFamily: theme.font.sansSemi, fontSize: 14, fontVariant: ['tabular-nums'] },
  num: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13, fontVariant: ['tabular-nums'], width: 54, textAlign: 'right' },
  detail: { gap: 4, padding: 12, borderWidth: 1, borderColor: theme.colors.rule, backgroundColor: theme.colors.panel, marginVertical: 6 },
  devs: { flexDirection: 'row', flexWrap: 'wrap', gap: 12 },
  vrow: { flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 7, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  prow: { flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 5 },
  stack: { flex: 1, height: 10, flexDirection: 'row', overflow: 'hidden', borderRadius: 1 },
}));
