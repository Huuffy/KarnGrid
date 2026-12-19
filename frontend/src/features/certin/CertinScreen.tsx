import { useLocalSearchParams } from 'expo-router';
/**
 * CERT-In: the rules we report under, and the reports themselves. Pick a reportable incident,
 * check each section of the official form (filled from Karna's data; type in what Karna cannot know), then generate
 * the final report in the form's layout as a PDF. Drafts are never sent automatically.
 */
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { Platform, Pressable, ScrollView, Text, TextInput, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { withStepUp } from '../../components/ui/StepUp';
import { certinApi, type FillStatus, type FormField } from '../../lib/api/certin';
import { commandApi, type Incident } from '../../lib/api/command';
import { useSession } from '../../stores/session';

const left = (s: number) => {
  const a = Math.abs(s);
  return `${Math.floor(a / 3600)} h ${Math.floor((a % 3600) / 60).toString().padStart(2, '0')} m`;
};
/** Plain words for who filled each field; the colour is never the only signal. */
const FILL: Record<FillStatus, { label: string }> = {
  karna: { label: 'Filled by Karñ' },
  needs_input: { label: 'Needs your input' },
  entered: { label: 'Entered by you' },
  demo: { label: 'Demo value' },
};
const FILL_ORDER: FillStatus[] = ['needs_input', 'demo', 'entered', 'karna'];

const errText = (e: unknown) => JSON.stringify((e as { response?: { data?: { detail?: unknown } } }).response?.data?.detail ?? 'failed');

export function StandardsView() {
  const q = useQuery({ queryKey: ['certin', 'standards'], queryFn: certinApi.standards, staleTime: 3600_000 });
  if (q.isPending) return <Text style={styles.dim}>Loading…</Text>;
  if (q.isError || !q.data) return <Text style={styles.dim}>The rules could not be loaded (incidents service).</Text>;
  const s = q.data;
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="certin-standards">
      <View style={{ gap: 4 }}>
        <Text style={styles.h1} role="heading" aria-level={1}>{s.title}</Text>
        <Text style={styles.dim}>{s.note}</Text>
      </View>
      {s.obligations.map((o) => (
        <View key={o.id} style={styles.ob}>
          <Text style={styles.obRule}>{o.rule}</Text>
          <Text style={styles.meta}>{o.source}</Text>
          <Text style={styles.cell}>{`How Karñ meets it: ${o.how}`}</Text>
          <Text style={styles.where}>{`Where: ${o.where}`}</Text>
        </View>
      ))}
      <View style={{ gap: 6 }}>
        <Text style={styles.h2}>The 20 incident types CERT-In asks to be reported (Annexure I)</Text>
        {s.categories.map((c) => (
          <Text key={c.no} style={styles.cell}><Text style={styles.num}>{`${c.no}.  `}</Text>{c.title}</Text>
        ))}
      </View>
    </ScrollView>
  );
}

function FormSection({ iid, keys, fields, canEdit, onSaved }: {
  iid: string; keys: string[]; fields: Record<string, FormField>; canEdit: boolean; onSaved: () => void;
}) {
  const { theme } = useUnistyles();
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => setDraft({}), [iid, keys.join()]);
  const changed = Object.keys(draft).filter((k) => draft[k] !== (fields[k]?.status === 'needs_input' ? '' : fields[k]?.value));
  const save = async () => {
    try {
      await certinApi.saveFields(iid, Object.fromEntries(changed.map((k) => [k, draft[k]])));
      setMsg(`Saved ${changed.length} field${changed.length === 1 ? '' : 's'}.`);
      setDraft({});
      onSaved();
    } catch (e) {
      setMsg(`Not saved: ${errText(e)}`);
    }
  };
  return (
    <View style={{ gap: 12 }}>
      {keys.filter((k) => fields[k]).map((k) => {
        const f = fields[k];
        const st: FillStatus = f.status ?? 'karna';
        const needs = st === 'needs_input';
        const locked = k === 'report_id';
        const hue = theme.formFill[st];
        // a field Karñ cannot fill starts empty with a prompt, not with the "not recorded" sentence
        const shown = draft[k] ?? (needs ? '' : f.value);
        return (
          <View key={k} style={[styles.field, { borderLeftColor: hue }]} testID={`fieldrow-${k}`}>
            <View style={styles.fieldHead}>
              <Text style={styles.label}>{f.label}</Text>
              <View style={[styles.chip, { borderColor: hue }]}>
                <Text style={[styles.chipText, { color: hue }]}>{locked ? 'Set by Karñ' : FILL[st].label}</Text>
              </View>
            </View>
            {canEdit && !locked ? (
              <TextInput style={[styles.input, needs && { borderColor: hue }, shown.length > 80 && { minHeight: 64 }]}
                multiline={shown.length > 80} value={shown} placeholder={needs ? 'Karñ does not hold this. Type the value here.' : undefined}
                placeholderTextColor={theme.colors.textDim}
                onChangeText={(v) => setDraft((d) => ({ ...d, [k]: v }))} testID={`field-${k}`} />
            ) : (
              <Text style={styles.cell}>{f.value}</Text>
            )}
            {(st === 'entered' || st === 'demo') && f.derived ? <Text style={styles.meta}>{`Karñ had: ${f.derived}`}</Text> : null}
            {st === 'demo' || st === 'entered' ? <Text style={styles.meta}>{f.source}</Text> : null}
          </View>
        );
      })}
      {canEdit ? (
        <Pressable disabled={!changed.length} onPress={save} style={[styles.btn, !changed.length && { opacity: 0.4 }]} testID="save-section">
          <Text style={styles.btnText}>{changed.length ? `Save ${changed.length} change${changed.length === 1 ? '' : 's'}` : 'No changes to save'}</Text>
        </Pressable>
      ) : null}
      {msg ? <Text style={styles.meta}>{msg}</Text> : null}
    </View>
  );
}

function ReportEditor({ inc }: { inc: Incident }) {
  const { theme } = useUnistyles();
  const qc = useQueryClient();
  const perms = new Set(useSession((s) => s.user?.permissions) ?? []);
  const std = useQuery({ queryKey: ['certin', 'standards'], queryFn: certinApi.standards, staleTime: 3600_000 });
  const pv = useQuery({ queryKey: ['certin', 'preview', inc.id], queryFn: () => certinApi.preview(inc.id), enabled: perms.has('incident:act') });
  const vs = useQuery({ queryKey: ['certin', 'versions', inc.id], queryFn: () => certinApi.versions(inc.id) });
  const [sec, setSec] = useState(0);
  const [msg, setMsg] = useState<string | null>(null);
  const sections = std.data?.form_sections ?? [];
  const fields = Object.fromEntries((pv.data?.fields ?? []).map((f) => [f.key, f]));
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['certin', 'preview', inc.id] });
    qc.invalidateQueries({ queryKey: ['certin', 'versions', inc.id] });
  };
  const [filling, setFilling] = useState(false);
  const counts = pv.data?.counts;
  const toFill = (keys: string[]) => keys.filter((k) => fields[k]?.status === 'needs_input').length;
  const demoFill = async () => {
    setFilling(true);
    try {
      const r = await certinApi.demoFill(inc.id);
      setMsg(r.counts.needs_input
        ? `Demo values filled. ${r.counts.needs_input} field(s) still need input.`
        : 'Demo values filled. Every field now has a value: you can generate the PDF.');
      refresh();
    } catch (e) {
      setMsg(`Demo values not filled: ${errText(e)}`);
    } finally {
      setFilling(false);
    }
  };
  const generate = async () => {
    try {
      const r = await withStepUp(() => certinApi.generate(inc.id));
      setMsg(`Final report generated (fingerprint ${r.pdf_sha256.slice(0, 12)}…). Download it below and send it from the official mailbox.`);
      refresh();
    } catch (e) {
      setMsg(`Not generated: ${errText(e)}`);
    }
  };
  const download = async (version: number) => {
    const blob = await certinApi.pdf(inc.id, version);
    if (Platform.OS === 'web') {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `CERT-In_${inc.id}_v${version}.pdf`;
      a.click();
    }
  };
  if (!perms.has('incident:act')) return <Text style={styles.dim}>Your role can read reports but not fill the form.</Text>;
  if (pv.isPending || std.isPending) return <Text style={styles.dim}>Loading the form…</Text>;
  if (pv.isError) return <Text style={styles.dim}>The form could not be loaded (incidents service).</Text>;
  return (
    <View style={{ gap: 16 }} testID="certin-editor">
      <View style={{ gap: 2 }}>
        <Text style={styles.h2}>{pv.data?.form}</Text>
        <Text style={styles.meta}>{pv.data?.basis}</Text>
      </View>
      {counts ? (
        <View style={styles.fillBar} testID="fill-summary">
          <View style={styles.legend}>
            {FILL_ORDER.map((st) => (
              <View key={st} style={styles.legendItem}>
                <View style={[styles.swatch, { backgroundColor: theme.formFill[st] }]} />
                <Text style={styles.meta}><Text style={styles.legendNum}>{counts[st]}</Text>{` ${FILL[st].label.charAt(0).toLowerCase()}${FILL[st].label.slice(1)}`}</Text>
              </View>
            ))}
          </View>
          <Text style={styles.meta}>
            {counts.needs_input
              ? `${counts.needs_input} field(s) Karñ cannot fill are marked amber. Type them in, or fill demo values to get a complete PDF now.`
              : 'Every field has a value. Check the sections, then generate the final report.'}
          </Text>
          {pv.data?.demo_fill_available && counts.needs_input ? (
            <Pressable onPress={demoFill} disabled={filling} style={[styles.btnDemo, filling && { opacity: 0.5 }]} testID="demo-fill">
              <Text style={styles.btnDemoText}>{filling ? 'Filling…' : `Fill ${counts.needs_input} demo value${counts.needs_input === 1 ? '' : 's'}`}</Text>
            </Pressable>
          ) : null}
        </View>
      ) : null}
      <View style={styles.secBar} role="tablist">
        {sections.map((s, i) => {
          const n = toFill(s.keys);
          return (
            <Pressable key={s.title} onPress={() => setSec(i)} role="tab" aria-selected={i === sec} style={[styles.secTab, i === sec && styles.secTabOn]} testID={`sec-${i}`}>
              <Text style={[styles.secText, i === sec && styles.secTextOn]}>
                {`${String.fromCharCode(65 + i)}. ${s.title}`}
                {n ? <Text style={{ color: theme.formFill.needs_input }}>{`  ${n} to fill`}</Text> : null}
              </Text>
            </Pressable>
          );
        })}
      </View>
      {sections[sec] ? <FormSection iid={inc.id} keys={sections[sec].keys} fields={fields} canEdit onSaved={refresh} /> : null}
      <View style={styles.finalBox}>
        <Text style={styles.h2}>Final report</Text>
        <Text style={styles.meta}>Generates the CERT-In form with every section above as a PDF in the form's layout (numbered fields, Annexure I tick list, declaration), records its fingerprint in the audit log and the ledger, and prepares the email. Nobody is emailed automatically.</Text>
        {counts?.needs_input ? <Text style={[styles.meta, { color: theme.formFill.needs_input }]}>{`${counts.needs_input} field(s) are still empty: they print amber in the PDF for the officer to fill by hand.`}</Text> : null}
        {counts?.demo ? <Text style={[styles.meta, { color: theme.formFill.demo }]}>{`${counts.demo} demo value(s) print blue with a footnote saying they are not real data.`}</Text> : null}
        {perms.has('incident:submit') ? (
          <Pressable onPress={generate} style={styles.btnGold} testID="generate-report">
            <Text style={styles.btnGoldText}>{`Generate final report (version ${(vs.data?.[0]?.version ?? 0) + 1}, you will confirm your identity)`}</Text>
          </Pressable>
        ) : <Text style={styles.meta}>Your role cannot submit reports.</Text>}
        {msg ? <Text style={styles.cell} role="status">{msg}</Text> : null}
        {(vs.data ?? []).map((v) => (
          <View key={v.id} style={styles.version}>
            <View style={styles.row}>
              <Text style={styles.cell}>{`Version ${v.version}, ${new Date(v.generated_at * 1000).toLocaleString()} by ${v.generated_by}`}</Text>
              <Pressable onPress={() => download(v.version)} style={styles.btn} testID={`pdf-${v.version}`}><Text style={styles.btnText}>Download PDF</Text></Pressable>
            </View>
            <Text style={styles.meta}>{`To ${v.email_draft.to.join(', ')}; copy ${v.email_draft.cc.join(', ')}. Subject: ${v.email_draft.subject}`}</Text>
            <Text style={styles.meta}>{`Email status: ${v.email_draft.status === 'draft_only' ? 'draft, not sent' : v.email_draft.status}. Fingerprint ${v.pdf_sha256.slice(0, 16)}…`}</Text>
          </View>
        ))}
      </View>
    </View>
  );
}

export function ReportsView() {
  const { theme } = useUnistyles();
  const inc = useQuery({ queryKey: ['command', 'incidents'], queryFn: commandApi.incidents, refetchInterval: 30_000 });
  const [now, setNow] = useState(Date.now() / 1000);
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now() / 1000), 30_000);
    return () => clearInterval(id);
  }, []);
  const list = (inc.data ?? []).filter((i) => i.is_reportable).sort((a, b) => (a.certin_due_at ?? 0) - (b.certin_due_at ?? 0));
  // /certin?incident=INC-... (from the Command clock rail) opens that report directly
  const params = useLocalSearchParams<{ incident?: string }>();
  const [pick, setPick] = useState<string | null>(typeof params.incident === 'string' ? params.incident : null);
  useEffect(() => { if (typeof params.incident === 'string') setPick(params.incident); }, [params.incident]);
  const cur = list.find((i) => i.id === pick) ?? null;
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="certin-reports">
      <View style={{ gap: 4 }}>
        <Text style={styles.h1} role="heading" aria-level={1}>CERT-In reports</Text>
        <Text style={styles.dim}>Pick an incident, check each section of the form, type in what Karñ cannot know, then generate the final report.</Text>
      </View>
      <View style={styles.split}>
        <View style={styles.listCol}>
          {inc.isError ? <Text style={styles.dim}>Incidents unavailable.</Text> : null}
          {list.length === 0 && inc.data ? <Text style={styles.dim}>No reportable incident is open.</Text> : null}
          {list.slice(0, 60).map((i) => {
            const rem = (i.certin_due_at ?? 0) - now;
            const done = !!i.certin_reported_at;
            return (
              <Pressable key={i.id} onPress={() => setPick(i.id)} style={[styles.incRow, pick === i.id && styles.incOn]} testID={`inc-${i.id}`}>
                <Text style={styles.cell} numberOfLines={1}>{i.title}</Text>
                <Text style={styles.meta}>
                  <Text style={styles.mono}>{i.id}</Text>
                  {`  category ${i.certin_category ?? '–'}, ${i.sldc_code ?? i.region ?? 'national'}  `}
                  <Text style={{ color: done ? theme.rag.ok : rem < 0 ? theme.rag.crit : theme.gold.text }}>
                    {done ? 'reported' : rem < 0 ? `${left(rem)} overdue` : `${left(rem)} left`}
                  </Text>
                </Text>
              </Pressable>
            );
          })}
        </View>
        <View style={styles.formCol}>
          {cur ? <ReportEditor key={cur.id} inc={cur} /> : <Text style={styles.dim}>Choose an incident on the left to open its CERT-In form.</Text>}
        </View>
      </View>
    </ScrollView>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 16, xl: 28 }, paddingVertical: 24, gap: 22 },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: { xs: 26, xl: 32 } },
  h2: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 17 },
  dim: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14, lineHeight: 20, flexShrink: 1 },
  mono: { color: theme.gold.text, fontFamily: theme.font.mono, fontSize: 12 },
  num: { color: theme.gold.text, fontFamily: theme.font.sansSemi },
  ob: { gap: 4, paddingVertical: 12, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  obRule: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 16 },
  where: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  split: { flexDirection: { xs: 'column', xl: 'row' }, gap: 28, alignItems: 'flex-start' },
  listCol: { flex: 2, minWidth: 0, width: '100%' },
  formCol: { flex: 3, minWidth: 0, width: '100%' },
  incRow: { paddingVertical: 10, paddingHorizontal: 8, gap: 2, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  incOn: { backgroundColor: theme.colors.well },
  secBar: { flexDirection: 'row', flexWrap: 'wrap', gap: 16, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  secTab: { paddingVertical: 8, borderBottomWidth: 2, borderBottomColor: 'transparent', marginBottom: -1 },
  secTabOn: { borderBottomColor: theme.gold.base },
  secText: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 14 },
  secTextOn: { color: theme.colors.text },
  field: { gap: 4, borderLeftWidth: 3, paddingLeft: 10 },
  chip: { borderWidth: 1, borderRadius: 2, paddingHorizontal: 6, paddingVertical: 1 },
  chipText: { fontFamily: theme.font.sansMedium, fontSize: 11 },
  fillBar: { gap: 8, padding: 12, borderWidth: 1, borderColor: theme.colors.rule, backgroundColor: theme.colors.well },
  legend: { flexDirection: 'row', flexWrap: 'wrap', gap: 16 },
  legendItem: { flexDirection: 'row', alignItems: 'center', gap: 6 },
  swatch: { width: 10, height: 10, borderRadius: 1 },
  legendNum: { color: theme.colors.text, fontFamily: theme.font.sansSemi },
  btnDemo: { minHeight: 36, paddingHorizontal: 14, justifyContent: 'center', borderRadius: theme.radius.tile, borderWidth: 1,
    borderColor: theme.formFill.demo, alignSelf: 'flex-start' },
  btnDemoText: { color: theme.formFill.demo, fontFamily: theme.font.sansMedium, fontSize: 13 },
  fieldHead: { flexDirection: 'row', justifyContent: 'space-between', gap: 12 },
  label: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 13, flexShrink: 1 },
  src: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11 },
  srcEntered: { color: theme.gold.text },
  input: { minHeight: 38, paddingHorizontal: 10, paddingVertical: 8, borderRadius: theme.radius.tile, borderWidth: 1, borderColor: theme.colors.rule,
    color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 14, backgroundColor: theme.colors.well },
  row: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' },
  finalBox: { gap: 10, padding: 16, borderWidth: 1, borderColor: theme.gold.deep, borderRadius: theme.radius.tile },
  version: { gap: 3, paddingTop: 10, borderTopWidth: 1, borderTopColor: theme.colors.rule },
  btn: { minHeight: 36, paddingHorizontal: 14, justifyContent: 'center', alignItems: 'center', borderRadius: theme.radius.tile, borderWidth: 1,
    borderColor: theme.colors.rule, backgroundColor: theme.colors.well, alignSelf: 'flex-start' },
  btnText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  btnGold: { minHeight: 40, paddingHorizontal: 16, justifyContent: 'center', alignItems: 'center', borderRadius: theme.radius.tile,
    backgroundColor: theme.gold.base, alignSelf: 'flex-start' },
  btnGoldText: { color: '#000000', fontFamily: theme.font.sansSemi, fontSize: 14 },
}));
