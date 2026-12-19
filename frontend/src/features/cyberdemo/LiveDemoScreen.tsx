/**
 * Live attack demo: one page, one story, little text.
 *   1 Healthy   the target on the map with its live reading (e.g. a substation RTU's MW)
 *   2 Attack    Launch runs the real attack console; each step is explained; frames reach the device
 *   3 Detect    Karñ flags the device (map turns red, banner)          4 Alert    the manager is notified
 *   5 Impact    what the device powers: hospitals, water pumps, transport, and their backup hours
 *   6 Isolate   one button with its price vs doing nothing; the trip is averted if in time
 *   7 Decoy     a decoy twin takes the device's place; the hacker's commands land there and are captured
 *   8 Proof     every step sealed on the blockchain; CERT-In report ready
 */
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { router } from 'expo-router';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import GridMap from '../../components/map/GridMap';
import { commandApi } from '../../lib/api/command';
import { cyberDemoApi, explainApi, storyApi, type ConsoleState, type LibraryAttack } from '../../lib/api/cyberdemo';
import type { CyberAlert } from '../../lib/api/ops';
import { TARGETS } from '../../stores/target';
import { ProofPanel, isShadow, istTime, plainName, usePlain, whyFired } from './explain';
import { useBrief, useIsolations } from './Mitigate';
import { ImpactPanel, ManagerPanel, ReadingChart, RespondPanel, SECTOR } from './StoryPanels';
import { Terminal } from './Terminal';

const errText = (e: unknown) =>
  String((e as { response?: { data?: { detail?: unknown } } }).response?.data?.detail ?? (e as Error)?.message ?? 'failed');
type Seen = CyberAlert & { seen: number; last_ts?: number };
const segs = (pts: number[][]) => pts.slice(1).flatMap((p, i) => [pts[i][0], pts[i][1], p[0], p[1]]);
const SECTOR_HUE: Record<string, string> = { health: '#FF6B8A', water: '#45B3F0', transport: '#3CC7B4', emergency: '#F28C28', telecom: '#C08AF2', cloud: '#8C877C' };

export function LiveDemoScreen() {
  const { theme, rt } = useUnistyles();
  const qc = useQueryClient();
  const plain = usePlain();
  const lib = useQuery({ queryKey: ['cyberdemo', 'library'], queryFn: cyberDemoApi.library, staleTime: 10 * 60_000 });
  const cards = lib.data?.live_demo ?? [];
  const [scenario, setScenario] = useState<string | null>(null);
  const card = cards.find((c) => c.scenario === scenario) ?? cards.find((c) => c.target === 'grid') ?? cards[0];
  const attack: LibraryAttack | undefined = lib.data?.attacks.find((a) => a.id === card?.attack);
  const narration = card?.narration;

  // ---------------------------------------------------------------- console
  const [con, setCon] = useState<ConsoleState | null>(null);
  const [lines, setLines] = useState<string[]>([]);
  const next = useRef(0);
  const runId = useRef<string | null>(null);
  const [launchErr, setLaunchErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [showConsole, setShowConsole] = useState(true);
  useEffect(() => {
    let alive = true;
    const tick = async () => {
      try {
        const c = await cyberDemoApi.console(next.current);
        if (!alive) return;
        if (c.run_id !== runId.current) {
          runId.current = c.run_id;
          const full = c.run_id ? await cyberDemoApi.console(0) : c;
          if (!alive) return;
          next.current = full.next;
          setLines(full.lines);
          setCon(full);
          return;
        }
        if (c.lines.length) {
          next.current = c.next;
          setLines((l) => [...l, ...c.lines]);
        }
        setCon(c);
      } catch {
        // optional
      }
    };
    void tick();
    const id = setInterval(tick, 1000);
    return () => { alive = false; clearInterval(id); };
  }, []);
  const running = !!con?.running;
  const sameRun = !!(con?.scenario && card && con.scenario === card.scenario);
  const launch = async () => {
    if (!card) return;
    setBusy(true);
    setLaunchErr(null);
    try { await cyberDemoApi.launch(card.scenario); } catch (e) { setLaunchErr(errText(e)); } finally { setBusy(false); }
  };
  const stop = async () => { try { await cyberDemoApi.stop(); } catch (e) { setLaunchErr(errText(e)); } };

  // ---------------------------------------------------------------- targets (preview before launch), readings
  const preview = useQuery({ queryKey: ['story', 'preview', card?.scenario], queryFn: () => storyApi.preview(card!.scenario),
    enabled: !!card && !sameRun, refetchInterval: 5000 });
  const targetsMap = sameRun ? con?.targets ?? {} : preview.data?.targets ?? {};
  const ids = useMemo(() => Object.values(targetsMap).flat(), [JSON.stringify(targetsMap)]); // eslint-disable-line react-hooks/exhaustive-deps
  const readings = (sameRun ? con?.telemetry : preview.data?.telemetry) ?? {};
  const startTs = sameRun ? con?.started ?? null : null;
  const hits = sameRun ? con?.hits ?? [] : [];
  const hitBy = new Map(hits.map((h) => [h.device_id, h]));
  const loc = useQuery({ queryKey: ['locate', ids.join(',')], queryFn: () => commandApi.locate(ids), enabled: ids.length > 0, staleTime: 10 * 60_000 });
  const where = new Map((loc.data ?? []).map((d) => [d.device_id, d]));
  const name = (id: string) => where.get(id)?.name ?? id;
  const det = useQuery({
    queryKey: ['cyberdemo', 'det', ids.join(','), startTs], enabled: !!startTs && ids.length > 0, refetchInterval: running ? 3000 : 15000,
    queryFn: async () => {
      const out: Seen[] = [];
      for (const id of ids.slice(0, 12)) {
        for (const a of await cyberDemoApi.alerts(id)) {
          const seen = Math.max(a.ts, (a as Seen).last_ts ?? a.ts);
          // Karñ's own isolation raises an ingest-quarantine event: an effect of the response, not a detection
          if (seen >= (startTs ?? 0) - 5 && a.source !== 'rule:SR-QUARANTINE') out.push({ ...a, seen });
        }
      }
      return out.sort((a, b) => b.seen - a.seen);
    },
  });
  const dets = det.data ?? [];
  const trusted = dets.filter((a) => !isShadow(a));
  const flagged = [...new Set(trusted.map((a) => a.device_id).filter(Boolean) as string[])];
  const isoBy = useIsolations();
  const [sel, setSel] = useState<string | null>(null);
  const dev = sel && ids.includes(sel) ? sel : flagged[0] ?? ids[0] ?? null;
  const brief = useBrief(dev, startTs);
  const b = brief.data;
  const iso = dev ? isoBy.get(dev) : undefined;
  const isolated = iso?.state === 'active';
  const tripped = lines.some((l) => l.includes('BREAKERS OPEN')) && !lines.some((l) => l.includes('TRIP AVERTED'));
  const saved = lines.some((l) => l.includes('TRIP AVERTED')) || (isolated && !tripped);
  const notices = useQuery({ queryKey: ['story', 'notices', dev, startTs], queryFn: () => storyApi.notices(dev!, startTs), enabled: !!dev && !!startTs, refetchInterval: 5000 });
  const decoy = useQuery({ queryKey: ['story', 'decoy', dev], queryFn: () => storyApi.decoy(dev!), enabled: !!dev, refetchInterval: 4000 });
  const proofKeys = dev ? [...trusted.filter((a) => a.device_id === dev).slice(0, 2).map((a) => a.alert_id), dev, ...(decoy.data?.decoy_id ? [decoy.data.decoy_id] : [])] : [];
  const proof = useQuery({ queryKey: ['ledger', 'proof', proofKeys.join(',')], queryFn: () => explainApi.proof(proofKeys), enabled: proofKeys.length > 0, refetchInterval: 15000 });
  const firstTrusted = trusted.reduce((m, a) => Math.min(m, startTs && a.ts < startTs ? a.seen : a.ts), Infinity);
  const mttd = startTs && Number.isFinite(firstTrusted) ? Math.max(0, Math.round(firstTrusted - startTs)) : null;
  const latest = trusted[0];

  // ---------------------------------------------------------------- story stages
  const st = {
    healthy: Object.values(readings).some((r) => r.length > 0),
    attack: !!startTs,
    detect: flagged.length > 0,
    alert: (notices.data ?? []).length > 0,
    impact: flagged.length > 0 && !!b && (Object.keys(b.cascade.by_sector).length > 0 || !!b.cascade.fed_by),
    isolate: isolated,
    decoy: !!decoy.data?.deployed && (decoy.data.profile?.touches ?? 0) > 0,
    proof: (proof.data?.items ?? []).some((r) => r.seal.state === 'sealed' && r.action.startsWith('isolation')),
  };
  const STAGES: [keyof typeof st, string, string][] = [
    ['healthy', '💚', 'Healthy'], ['attack', '⚔', 'Attack'], ['detect', '🎯', 'Detected'], ['alert', '📣', 'Manager alerted'],
    ['impact', '🏥', 'Impact'], ['isolate', '🛡', 'Isolated'], ['decoy', '🪤', 'Hacker diverted'], ['proof', '⛓', 'Sealed'],
  ];
  const current = STAGES.findIndex(([k]) => !st[k]);

  // ---------------------------------------------------------------- map
  const at = (id: string) => { const d = where.get(id); return d && d.lon != null ? [d.lon, d.lat] : null; };
  const devPos = dev ? at(dev) : null;
  const sites = (b?.cascade.sites ?? []).filter((s) => s.lon != null);
  const route = (b?.route ?? []).filter((r) => r.lon != null).map((r) => [r.lon as number, r.lat as number]);
  const pts = [...ids.map(at).filter(Boolean) as number[][], ...sites.map((s) => [s.lon, s.lat]), ...route];
  const bounds: [number, number, number, number] | null = pts.length
    ? [Math.min(...pts.map((p) => p[0])) - 0.08, Math.min(...pts.map((p) => p[1])) - 0.08, Math.max(...pts.map((p) => p[0])) + 0.08, Math.max(...pts.map((p) => p[1])) + 0.08]
    : null;
  const devState = (id: string) => (isoBy.get(id)?.state === 'active' ? 'isolated' : flagged.includes(id) ? 'flagged' : hitBy.has(id) ? 'hit' : 'healthy');
  const DEV_COL = { isolated: theme.rag.ok, flagged: theme.rag.crit, hit: theme.rag.warn, healthy: theme.rag.ok } as const;
  const [pulse, setPulse] = useState(false);
  useEffect(() => { const id = setInterval(() => setPulse((p) => !p), 600); return () => clearInterval(id); }, []);
  const siteCol = (sector: string) => (tripped ? theme.rag.crit : SECTOR_HUE[sector] ?? theme.gold.base);
  const supply = devPos ? sites.flatMap((s) => [devPos[0], devPos[1], s.lon, s.lat]) : [];

  const steps = sameRun ? con?.steps ?? [] : [];
  const elapsed = startTs ? Date.now() / 1000 - startTs : 0;
  const trip = steps.find((s) => s.id === 'trip');
  const tripIn = trip && startTs && !trip.started ? Math.max(0, Math.round(trip.at_s - elapsed)) : null;

  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} testID="live-demo">
      {/* top: choose, launch, ledger */}
      <View style={styles.topRow}>
        <Text style={styles.h1} role="heading" aria-level={1}>Live attack demo</Text>
        <View style={styles.pills}>
          {cards.map((c) => {
            const t = TARGETS.find((x) => x.key === c.target);
            const on = card?.scenario === c.scenario;
            return (
              <Pressable key={c.scenario} onPress={() => { setScenario(c.scenario); setSel(null); }} disabled={running}
                style={[styles.pill, on && { borderColor: t?.hue ?? theme.gold.base, backgroundColor: theme.colors.well }]} testID={`card-${c.scenario}`}>
                <View style={[styles.dot, { backgroundColor: t?.hue ?? theme.gold.base }]} />
                <Text style={styles.pillText}>{t?.plain ?? c.target}</Text>
              </Pressable>
            );
          })}
        </View>
        {running ? (
          <Pressable onPress={stop} style={styles.btnStop} testID="stop-attack"><Text style={styles.btnStopText}>■ Stop</Text></Pressable>
        ) : (
          <Pressable onPress={launch} disabled={busy || !card} style={[styles.btnLaunch, (busy || !card) && { opacity: 0.5 }]} testID="launch-attack">
            <Text style={styles.btnLaunchText}>{busy ? 'Launching…' : '▶ Launch attack'}</Text>
          </Pressable>
        )}
        <LedgerBadge />
      </View>
      {narration?.intro ? <Text style={styles.intro}>{narration.intro}</Text> : null}
      {launchErr ? <Text style={[styles.intro, { color: theme.rag.crit }]}>{launchErr}</Text> : null}

      {/* the story, stage by stage */}
      <View style={styles.stages} testID="story-stages">
        {STAGES.map(([k, icon, label], i) => {
          const done = st[k];
          const now = i === current;
          return (
            <View key={k} style={[styles.stage, done && { borderColor: theme.rag.ok, backgroundColor: 'rgba(61,190,122,0.10)' }, now && { borderColor: theme.gold.base }]}>
              <Text style={styles.stageIcon}>{icon}</Text>
              <Text style={[styles.stageLabel, done && { color: theme.rag.ok }]} numberOfLines={1}>{label}</Text>
            </View>
          );
        })}
      </View>

      {/* hero: map | reading + steps + console */}
      <View style={styles.hero}>
        <View style={styles.mapCol}>
          <View style={styles.mapBox}>
            <GridMap key={rt.themeName} themeName={rt.themeName === 'light' ? 'light' : 'dark'} scope={{ level: 'national', code: 'IN' }}
              showSubstations={false} fitBounds={bounds}
              lines={[
                ...(supply.length ? [{ key: 'supply', color: tripped ? theme.rag.crit : saved ? theme.rag.ok : '#9AA4B2', coords: supply, width: 1.5, alpha: 160 }] : []),
                ...(route.length >= 2 ? [{ key: 'route', color: theme.gold.base, coords: segs(route), width: 2, alpha: 190 }] : []),
              ]}
              points={[
                ...Object.keys(SECTOR_HUE).map((sec) => ({ key: `site-${sec}`, color: siteCol(sec), radius: 6,
                  data: sites.filter((s) => s.sector === sec).map((s) => ({ device_id: s.id, label: `${SECTOR[sec]?.label ?? sec}: ${s.name ?? s.type.replace(/_/g, ' ')} · backup ${s.backup_hours ?? '?'} h${tripped ? ' · POWER LOST' : ''}`, lon: s.lon, lat: s.lat })) })),
                ...(['healthy', 'hit', 'flagged', 'isolated'] as const).map((k) => ({
                  key: `dev-${k}`, color: DEV_COL[k], radius: k === 'flagged' || k === 'hit' ? (pulse ? 15 : 10) : 11, ring: k === 'isolated' || k === 'healthy',
                  data: ids.filter((d) => at(d) && devState(d) === k).map((d) => ({ device_id: d, label: `${k.toUpperCase()}: ${name(d)}`, lon: at(d)![0], lat: at(d)![1] })) })),
              ]}
              onSelectPoint={(_k, it) => { if (ids.includes(it.device_id)) setSel(it.device_id); }}
              testID="live-map" />
            {latest ? (
              <Pressable onPress={() => latest.device_id && setSel(latest.device_id)} style={styles.banner} testID="alert-banner">
                <Text style={styles.bannerTag}>{`⚠ ALERT ${latest.priority} · ${istTime(latest.seen)} IST`}</Text>
                <Text style={styles.bannerText} numberOfLines={1}>{`${plainName(latest.canonical_class, plain.data?.classes)} · ${name(latest.device_id ?? '')}`}</Text>
              </Pressable>
            ) : null}
            {tripIn != null && !isolated ? (
              <View style={styles.countdown}><Text style={styles.countdownText}>{`⏱ Breakers open in ${Math.floor(tripIn / 60)}:${String(tripIn % 60).padStart(2, '0')} unless isolated`}</Text></View>
            ) : tripped ? (
              <View style={[styles.countdown, { borderColor: theme.rag.crit }]}><Text style={[styles.countdownText, { color: theme.rag.crit }]}>⚡ Substation tripped: sites on backup power</Text></View>
            ) : saved && startTs ? (
              <View style={[styles.countdown, { borderColor: theme.rag.ok }]}><Text style={[styles.countdownText, { color: theme.rag.ok }]}>✓ Isolated in time: power stays on</Text></View>
            ) : null}
            {startTs ? (
              <View style={styles.counters}>
                <Counter v={mttd != null ? `${mttd}s` : '–'} k="to detect" c={theme.gold.text} />
                <Counter v={String(hits.reduce((s, h) => s + h.sent, 0))} k="frames in" c={theme.rag.warn} />
                <Counter v={String(hits.reduce((s, h) => s + h.refused, 0))} k="blocked" c={theme.rag.ok} />
                <Counter v={String(decoy.data?.profile?.command_count ?? 0)} k="caught by decoy" c={theme.formFill.demo} />
              </View>
            ) : null}
          </View>
          <View style={styles.legend}>
            {[[theme.rag.ok, 'healthy / isolated'], [theme.rag.warn, 'under attack'], [theme.rag.crit, 'flagged'],
              ...Object.entries(SECTOR_HUE).filter(([k]) => sites.some((s) => s.sector === k)).map(([k, c]) => [c, SECTOR[k]?.label ?? k]), [theme.gold.base, 'route to control room']].map(([c, t]) => (
              <View key={t} style={styles.legendItem}><View style={[styles.swatch, { backgroundColor: c }]} /><Text style={styles.metaSmall}>{t}</Text></View>
            ))}
          </View>
        </View>

        <View style={styles.sideCol}>
          {dev ? <ReadingChart readings={readings[dev] ?? []} launchedAt={startTs} name={name(dev)} /> : <Text style={styles.meta}>Pick a system to see its live readings.</Text>}
          <View style={styles.steps}>
            {(steps.length ? steps : Object.keys(narration?.steps ?? {}).map((id) => ({ id, at_s: 0, started: false, done: false, devices: [] as string[], techniques: [] as string[] }))).map((s, i) => {
              const n = narration?.steps?.[s.id];
              const now = s.started && !s.done && running;
              const caught = s.started && trusted.some((a) => (s.devices ?? []).includes(a.device_id ?? '') && a.seen >= (startTs ?? 0) + s.at_s - 5);
              const averted = s.id === 'trip' && saved;
              const col = averted ? theme.rag.ok : !s.started ? theme.colors.rule : caught ? theme.rag.ok : now ? theme.rag.warn : theme.colors.textDim;
              return (
                <View key={s.id} style={styles.step}>
                  <View style={[styles.stepDot, { borderColor: col, backgroundColor: s.started || averted ? col : 'transparent' }]}><Text style={styles.stepNo}>{i + 1}</Text></View>
                  <View style={{ flex: 1 }}>
                    <Text style={[styles.stepTitle, !s.started && !averted && { color: theme.colors.textDim }]} numberOfLines={1}>{n?.attacker ?? s.id}</Text>
                    <Text style={[styles.metaSmall, { color: col }]} numberOfLines={1}>
                      {averted ? '✓ averted by isolation' : caught ? '✓ caught' : now ? '● now' : s.started ? 'done' : `at ${Math.round(s.at_s)} s`}
                    </Text>
                  </View>
                </View>
              );
            })}
          </View>
          <Pressable onPress={() => setShowConsole(!showConsole)}><Text style={styles.toggle}>{showConsole ? '▾ Attack console' : '▸ Attack console'}</Text></Pressable>
          {showConsole ? <Terminal command={sameRun ? con?.command : undefined} lines={sameRun ? lines : []} running={running} height={230} /> : null}
        </View>
      </View>

      {/* detect & alert | respond | prove */}
      <View style={styles.cols}>
        <View style={styles.col}>
          <Head n="1" t="Detect and alert" />
          {!startTs ? <Text style={styles.meta}>Launch the attack.</Text> : !dets.length ? <Text style={styles.meta}>{running ? 'Watching…' : 'No alerts this run.'}</Text> : null}
          {trusted.slice(0, 3).map((a) => (
            <Pressable key={a.alert_id} onPress={() => a.device_id && setSel(a.device_id)} style={[styles.alert, { borderLeftColor: a.priority === 'P1' ? theme.rag.crit : theme.rag.warn }]} testID={`det-${a.alert_id}`}>
              <View style={styles.rowBetween}>
                <Text style={styles.alertTitle} numberOfLines={1}>{plainName(a.canonical_class, plain.data?.classes)}</Text>
                <Text style={[styles.prio, { color: a.priority === 'P1' ? theme.rag.crit : theme.rag.warn }]}>{a.priority}</Text>
              </View>
              <Text style={styles.metaSmall} numberOfLines={2}>{`+${startTs ? Math.max(0, Math.round(a.seen - startTs)) : '–'} s · ${whyFired(a, plain.data?.novelty_min)}`}</Text>
            </Pressable>
          ))}
          {dev && startTs ? <ManagerPanel deviceId={dev} since={startTs} /> : null}
          {b ? <ImpactPanel b={b} tripped={tripped} saved={!!saved} /> : null}
        </View>

        <View style={styles.col}>
          <Head n="2" t="Respond" />
          {b ? <RespondPanel b={b} iso={iso} recommended={attack?.isolation_level} onChanged={() => { void qc.invalidateQueries({ queryKey: ['iso', 'list'] }); }} /> : <Text style={styles.meta}>…</Text>}
          {b ? <AiBox deviceId={b.device.id} since={startTs} /> : null}
        </View>

        <View style={styles.col}>
          <Head n="3" t="Prove and prevent" />
          {proofKeys.length ? <ProofPanel keys={proofKeys} max={5} /> : null}
          {attack?.exposure_live ? (
            <View style={styles.prevent}>
              <Text style={styles.bigWarn}>{attack.exposure_live.with_weakness.toLocaleString('en-IN')}</Text>
              <Text style={styles.metaSmall}>{`more devices have the same weakness (of ${attack.exposure_live.devices.toLocaleString('en-IN')})`}</Text>
              {attack.prevent.slice(0, 2).map((p, i) => <Text key={i} style={[styles.metaSmall, { color: theme.rag.ok }]}>{`✓ ${p.control}`}</Text>)}
              <Pressable onPress={() => router.push('/vulns')}><Text style={styles.link}>See all exposed devices →</Text></Pressable>
            </View>
          ) : null}
          {b?.incident ? (
            <Pressable onPress={() => router.push({ pathname: '/certin', params: { incident: b.incident!.id } })} style={styles.certin} testID="certin-link">
              <Text style={styles.cellStrong}>{`§ CERT-In report due ${b.incident.certin_due_ist?.slice(12, 17) ?? ''} IST`}</Text>
              <Text style={styles.link}>Open the prefilled report →</Text>
            </Pressable>
          ) : null}
        </View>
      </View>
    </ScrollView>
  );
}

function AiBox({ deviceId, since }: { deviceId: string; since: number | null }) {
  const { theme } = useUnistyles();
  const qc = useQueryClient();
  const b = useBrief(deviceId, since).data;
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  if (!b) return null;
  const ask = async () => {
    setBusy(true);
    setErr(null);
    try { await cyberDemoApi.ai(deviceId, { since, fresh: !!b.ai }); void qc.invalidateQueries({ queryKey: ['cyberdemo', 'brief', deviceId] }); }
    catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };
  return (
    <View style={[styles.ai, { borderColor: theme.formFill.demo }]} testID="ai-box">
      <View style={styles.rowBetween}>
        <Text style={styles.cellStrong}>✦ AI insight</Text>
        {b.ai ? <Text style={styles.metaSmall}>{`${b.ai.input_tokens + b.ai.output_tokens} tokens`}</Text> : null}
      </View>
      {b.ai?.answer.headline ? <Text style={styles.cell}>{b.ai.answer.headline}</Text> : null}
      {(b.ai?.answer.next_steps ?? []).slice(0, 3).map((s, i) => <Text key={i} style={styles.metaSmall}>{`${i + 1}. ${s}`}</Text>)}
      {b.ai_available ? (
        <Pressable onPress={ask} disabled={busy} style={styles.btnSmall} testID="ask-ai"><Text style={styles.btnSmallText}>{busy ? 'Thinking…' : b.ai ? 'Ask again' : 'Ask AI (one call)'}</Text></Pressable>
      ) : null}
      {err ? <Text style={[styles.metaSmall, { color: theme.rag.crit }]}>{err}</Text> : null}
    </View>
  );
}

function Head({ n, t }: { n: string; t: string }) {
  return (
    <View style={styles.head}>
      <Text style={styles.headNum}>{n}</Text>
      <Text style={styles.h2}>{t}</Text>
    </View>
  );
}

function Counter({ v, k, c }: { v: string; k: string; c: string }) {
  return (
    <View style={styles.counter}>
      <Text style={[styles.counterV, { color: c }]}>{v}</Text>
      <Text style={styles.counterK}>{k}</Text>
    </View>
  );
}

function LedgerBadge() {
  const { theme } = useUnistyles();
  const st = useQuery({ queryKey: ['ledger', 'status'], queryFn: cyberDemoApi.ledgerStatus, refetchInterval: 10000 });
  const ok = st.data?.badge.state === 'green';
  return (
    <View style={[styles.badge, { borderColor: ok ? theme.rag.ok : theme.rag.none }]} testID="ledger-badge">
      <Text style={[styles.metaSmall, { color: ok ? theme.rag.ok : theme.colors.textDim }]}>{ok ? `⛓ blockchain live · 4/4 · #${st.data?.health?.block ?? ''}` : '⛓ blockchain offline'}</Text>
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { paddingHorizontal: { xs: 14, xl: 22 }, paddingVertical: 16, gap: 12 },
  topRow: { flexDirection: 'row', alignItems: 'center', gap: 12, flexWrap: 'wrap' },
  h1: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 24, marginRight: 8 },
  h2: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 16 },
  meta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, lineHeight: 17 },
  metaSmall: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 11, lineHeight: 15 },
  cell: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 18 },
  cellStrong: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 13.5 },
  intro: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13, lineHeight: 19 },
  link: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  rowBetween: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', gap: 8 },
  pills: { flexDirection: 'row', gap: 6, flexWrap: 'wrap', flex: 1 },
  pill: { flexDirection: 'row', alignItems: 'center', gap: 6, paddingHorizontal: 12, paddingVertical: 8, borderWidth: 2, borderColor: theme.colors.rule, borderRadius: 20 },
  dot: { width: 9, height: 9, borderRadius: 5 },
  pillText: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 13 },
  btnLaunch: { minHeight: 44, paddingHorizontal: 22, justifyContent: 'center', borderRadius: 22, backgroundColor: theme.rag.crit },
  btnLaunchText: { color: '#FFFFFF', fontFamily: theme.font.sansSemi, fontSize: 15 },
  btnStop: { minHeight: 44, paddingHorizontal: 22, justifyContent: 'center', borderRadius: 22, borderWidth: 2, borderColor: theme.rag.crit },
  btnStopText: { color: theme.rag.crit, fontFamily: theme.font.sansSemi, fontSize: 15 },
  badge: { borderWidth: 1, borderRadius: 14, paddingHorizontal: 10, paddingVertical: 5 },
  stages: { flexDirection: 'row', gap: 6, flexWrap: 'wrap' },
  stage: { flex: 1, minWidth: 110, flexDirection: 'row', alignItems: 'center', gap: 6, paddingHorizontal: 10, paddingVertical: 8, borderWidth: 1.5,
    borderColor: theme.colors.rule, borderRadius: 8 },
  stageIcon: { fontSize: 16 },
  stageLabel: { color: theme.colors.textDim, fontFamily: theme.font.sansSemi, fontSize: 12.5, flexShrink: 1 },
  hero: { flexDirection: { xs: 'column', xl: 'row' }, gap: 12 },
  mapCol: { flex: 7, minWidth: 0, gap: 6 },
  sideCol: { flex: 5, minWidth: 0, gap: 8 },
  mapBox: { height: 540, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 10, overflow: 'hidden' },
  banner: { position: 'absolute', top: 10, left: 10, right: 60, paddingHorizontal: 12, paddingVertical: 8, backgroundColor: 'rgba(20,8,8,0.9)',
    borderWidth: 2, borderColor: theme.rag.crit, borderRadius: 8 },
  bannerTag: { color: theme.rag.crit, fontFamily: theme.font.sansSemi, fontSize: 11.5, letterSpacing: 0.5 },
  bannerText: { color: '#FFFFFF', fontFamily: theme.font.sansSemi, fontSize: 17 },
  countdown: { position: 'absolute', top: 76, left: 10, paddingHorizontal: 12, paddingVertical: 6, backgroundColor: 'rgba(10,10,12,0.9)',
    borderWidth: 2, borderColor: theme.rag.warn, borderRadius: 8 },
  countdownText: { color: theme.rag.warn, fontFamily: theme.font.sansSemi, fontSize: 14 },
  counters: { position: 'absolute', bottom: 34, left: 10, flexDirection: 'row', gap: 6 },
  counter: { paddingHorizontal: 10, paddingVertical: 5, backgroundColor: 'rgba(10,10,12,0.88)', borderRadius: 8, alignItems: 'center' },
  counterV: { fontFamily: theme.font.sansSemi, fontSize: 19 },
  counterK: { color: '#C8C8C8', fontFamily: theme.font.sans, fontSize: 10 },
  legend: { flexDirection: 'row', flexWrap: 'wrap', gap: 10 },
  legendItem: { flexDirection: 'row', alignItems: 'center', gap: 5 },
  swatch: { width: 9, height: 9, borderRadius: 5 },
  steps: { gap: 0 },
  step: { flexDirection: 'row', gap: 8, alignItems: 'center', paddingVertical: 4 },
  stepDot: { width: 22, height: 22, borderRadius: 11, borderWidth: 2, alignItems: 'center', justifyContent: 'center' },
  stepNo: { color: '#000000', fontFamily: theme.font.sansSemi, fontSize: 11 },
  stepTitle: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12.5 },
  toggle: { color: theme.gold.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  cols: { flexDirection: { xs: 'column', xl: 'row' }, gap: 12, alignItems: 'flex-start' },
  col: { flex: 1, minWidth: 0, width: '100%', gap: 10, padding: 12, borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 10 },
  head: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  headNum: { width: 26, height: 26, borderRadius: 13, textAlign: 'center', lineHeight: 26, color: '#000000', backgroundColor: theme.gold.base,
    fontFamily: theme.font.sansSemi, fontSize: 13, overflow: 'hidden' },
  alert: { gap: 2, padding: 8, borderLeftWidth: 4, borderRadius: 4, backgroundColor: theme.colors.well },
  alertTitle: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 13.5, flexShrink: 1 },
  prio: { fontFamily: theme.font.sansSemi, fontSize: 12 },
  prevent: { gap: 3, padding: 10, backgroundColor: theme.colors.well, borderRadius: 8 },
  bigWarn: { color: theme.rag.warn, fontFamily: theme.font.sansSemi, fontSize: 28 },
  certin: { gap: 3, padding: 10, borderWidth: 1, borderColor: theme.gold.deep, borderRadius: 8 },
  ai: { gap: 5, padding: 10, borderWidth: 1, borderRadius: 8 },
  btnSmall: { minHeight: 32, paddingHorizontal: 10, justifyContent: 'center', alignItems: 'center', borderRadius: 6, borderWidth: 1,
    borderColor: theme.colors.rule, backgroundColor: theme.colors.well, alignSelf: 'flex-start' },
  btnSmallText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
}));
