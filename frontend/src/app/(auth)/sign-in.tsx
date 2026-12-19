import { useQuery } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, useState, type ComponentRef } from 'react';
import { Pressable, ScrollView, Text, TextInput, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { KarnLogo } from '../../components/ui/KarnLogo';
import { NO_REGION, demoTotp, groupAccounts, regionsOf, totpSecret } from '../../features/auth/demoAccounts';
import { useLocaleStore, useT } from '../../i18n';
import { auth } from '../../lib/api/client';
import { API_BASE } from '../../lib/api/config';
import { AuthError } from '../../lib/auth/authClient';
import type { DemoAccount } from '../../lib/api/types';

type Step = { kind: 'password' } | { kind: 'mfa'; mfaToken: string; username: string };

function errorText(t: ReturnType<typeof useT>, e: unknown): string {
  if (e instanceof AuthError) {
    if (e.kind === 'network') return t('signIn.errorNetwork', { base: API_BASE });
    if (e.kind === 'mfa') return t('signIn.errorMfa');
    if (e.kind === 'credentials') return t('signIn.errorCredentials');
  }
  return t('signIn.errorNetwork', { base: API_BASE });
}

function scopeLabel(t: ReturnType<typeof useT>, a: DemoAccount): string {
  if (a.scope_level === 'national') return t('scope.national');
  const s = t(`scope.${a.scope_level}`, { code: a.scope_code });
  return a.scope_level === 'area' && a.region ? `${s} / ${a.region}` : s;
}

function AccountCard({
  a,
  selected,
  onPick,
}: {
  a: DemoAccount;
  selected: boolean;
  onPick: (a: DemoAccount) => void;
}) {
  const t = useT();
  return (
    <Pressable
      onPress={() => onPick(a)}
      style={[styles.card, selected && styles.cardSelected]}
      accessibilityRole="button"
      aria-pressed={selected}
      accessibilityLabel={`${a.display_name}, ${a.username}`}
      testID={`account-${a.username}`}
    >
      <Text style={styles.cardName} numberOfLines={2}>
        {a.display_name}
      </Text>
      <Text style={styles.cardUser}>{a.username}</Text>
      <View style={styles.cardFoot}>
        <Text style={styles.cardScope}>{scopeLabel(t, a)}</Text>
        {a.mfa_required ? <Text style={styles.cardMfa}>{t('signIn.needsMfa')}</Text> : null}
      </View>
    </Pressable>
  );
}

/** S1: demo-account picker → prefilled form → Sign in → TOTP step when the server asks. */
export default function SignIn() {
  const t = useT();
  const { theme } = useUnistyles();
  const toggleLocale = useLocaleStore((s) => s.toggle);
  const scroller = useRef<ComponentRef<typeof ScrollView>>(null);

  const config = useQuery({ queryKey: ['auth', 'config'], queryFn: auth.getConfig, retry: 1 });
  const demoEnabled = !!config.data?.demo_accounts_enabled;
  const accounts = useQuery({
    queryKey: ['auth', 'demo-accounts'],
    queryFn: auth.getDemoAccounts,
    enabled: demoEnabled,
    staleTime: 5 * 60_000,
  });

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [picked, setPicked] = useState<DemoAccount | null>(null);
  const [region, setRegion] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [step, setStep] = useState<Step>({ kind: 'password' });
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const list = accounts.data ?? [];
  const groups = useMemo(() => groupAccounts(list, { region, query }), [list, region, query]);
  const regions = useMemo(() => regionsOf(list), [list]);

  const pick = (a: DemoAccount) => {
    setPicked(a);
    setUsername(a.username);
    setPassword(a.password);
    setError(null);
    setStep({ kind: 'password' });
    scroller.current?.scrollTo({ y: 0, animated: true });
  };

  const submit = async () => {
    if (!username || !password || busy) return;
    setBusy(true);
    setError(null);
    try {
      const r = await auth.login(username.trim(), password);
      if ('mfaToken' in r) {
        setCode('');
        setStep({ kind: 'mfa', mfaToken: r.mfaToken, username: username.trim() });
      }
      // on success the (auth) layout redirects to the role's home
    } catch (e) {
      setError(errorText(t, e));
    } finally {
      setBusy(false);
    }
  };

  const verify = async () => {
    if (step.kind !== 'mfa' || code.length !== 6 || busy) return;
    setBusy(true);
    setError(null);
    try {
      await auth.verifyMfa(step.mfaToken, code);
    } catch (e) {
      setError(errorText(t, e));
    } finally {
      setBusy(false);
    }
  };

  const secret = step.kind === 'mfa' && picked?.username === step.username ? totpSecret(picked.totp_uri) : null;

  const form =
    step.kind === 'password' ? (
      <View style={styles.form} testID="sign-in-form">
        <Text style={styles.formTitle} role="heading">
          {t('signIn.title')}
        </Text>
        <Text style={styles.label} nativeID="lbl-user">
          {t('signIn.username')}
        </Text>
        <TextInput
          value={username}
          onChangeText={setUsername}
          autoCapitalize="none"
          autoCorrect={false}
          autoComplete="username"
          style={styles.input}
          aria-labelledby="lbl-user"
          testID="input-username"
        />
        <Text style={styles.label} nativeID="lbl-pass">
          {t('signIn.password')}
        </Text>
        <TextInput
          value={password}
          onChangeText={setPassword}
          secureTextEntry
          autoComplete="current-password"
          style={styles.input}
          aria-labelledby="lbl-pass"
          onSubmitEditing={submit}
          testID="input-password"
        />
        {error ? (
          <Text style={styles.error} role="alert" testID="sign-in-error">
            {error}
          </Text>
        ) : null}
        <Pressable
          onPress={submit}
          disabled={busy || !username || !password}
          style={[styles.button, (busy || !username || !password) && styles.buttonDisabled]}
          accessibilityRole="button"
          testID="submit-sign-in"
        >
          <Text style={styles.buttonText}>{busy ? t('signIn.signingIn') : t('signIn.submit')}</Text>
        </Pressable>
      </View>
    ) : (
      <View style={styles.form} testID="mfa-form">
        <Text style={styles.formTitle} role="heading">
          {t('signIn.mfaTitle')}
        </Text>
        <Text style={styles.hint}>{t('signIn.mfaHint', { user: step.username })}</Text>
        {secret ? (
          <View style={styles.secretBox}>
            <Text style={styles.label}>{t('signIn.mfaDemoSecret')}</Text>
            <Text style={styles.secret} selectable testID="totp-secret">
              {secret}
            </Text>
            <DemoCode secret={secret} onUse={setCode} />
          </View>
        ) : null}
        <Text style={styles.label} nativeID="lbl-code">
          {t('signIn.mfaCode')}
        </Text>
        <TextInput
          value={code}
          onChangeText={(v) => setCode(v.replace(/\D/g, '').slice(0, 6))}
          keyboardType="number-pad"
          autoComplete="one-time-code"
          maxLength={6}
          style={[styles.input, styles.codeInput]}
          aria-labelledby="lbl-code"
          onSubmitEditing={verify}
          autoFocus
          testID="input-totp"
        />
        {error ? (
          <Text style={styles.error} role="alert">
            {error}
          </Text>
        ) : null}
        <Pressable
          onPress={verify}
          disabled={busy || code.length !== 6}
          style={[styles.button, (busy || code.length !== 6) && styles.buttonDisabled]}
          accessibilityRole="button"
          testID="submit-totp"
        >
          <Text style={styles.buttonText}>{t('signIn.mfaSubmit')}</Text>
        </Pressable>
        <Pressable
          onPress={() => {
            setStep({ kind: 'password' });
            setError(null);
          }}
          style={styles.linkButton}
          accessibilityRole="button"
        >
          <Text style={styles.link}>{t('signIn.mfaBack')}</Text>
        </Pressable>
      </View>
    );

  return (
    <ScrollView ref={scroller} style={styles.screen} contentContainerStyle={styles.layout} testID="sign-in">
      <View style={styles.left}>
        <View style={styles.brandRow}>
          <View>
            <KarnLogo height={56} textColor={theme.colors.text} />
            <Text style={styles.tagline}>{t('app.tagline')}</Text>
          </View>
        </View>
        {config.data?.env && config.data.env !== 'prod' && demoEnabled ? (
          <View style={styles.banner} testID="demo-banner">
            <Text style={styles.bannerText}>{t('app.demoBanner')}</Text>
          </View>
        ) : null}
        {form}
        <Pressable onPress={toggleLocale} style={styles.linkButton} accessibilityRole="button">
          <Text style={styles.link}>{t('nav.language')}</Text>
        </Pressable>
      </View>

      <View style={styles.right}>
        {config.isError ? (
          <Text style={styles.error} role="alert">
            {t('signIn.errorNetwork', { base: API_BASE })}
          </Text>
        ) : config.data && !demoEnabled ? (
          <Text style={styles.hint}>{t('signIn.noDemo')}</Text>
        ) : (
          <>
            <View style={styles.pickHead}>
              <Text style={styles.pickTitle} role="heading">
                {t('signIn.pickAccount')}
              </Text>
              <Text style={styles.hint}>{t('signIn.pickHint')}</Text>
            </View>
            <View style={styles.filters}>
              <View style={styles.chips} role="radiogroup" aria-label={t('signIn.filterRegion')}>
                {[null, ...regions].map((r) => {
                  const active = region === r;
                  return (
                    <Pressable
                      key={r ?? 'all'}
                      onPress={() => setRegion(r)}
                      style={[styles.chip, active && styles.chipActive]}
                      role="radio"
                      aria-checked={active}
                      testID={`region-filter-${r ?? 'all'}`}
                    >
                      <Text style={[styles.chipText, active && styles.chipTextActive]}>
                        {r === null ? t('signIn.allRegions') : r === NO_REGION ? t('signIn.noRegion') : r}
                      </Text>
                    </Pressable>
                  );
                })}
              </View>
              <TextInput
                value={query}
                onChangeText={setQuery}
                placeholder={t('signIn.search')}
                placeholderTextColor={theme.colors.textDim}
                style={[styles.input, styles.search]}
                autoCapitalize="none"
                testID="account-search"
              />
            </View>
            {accounts.isPending ? <Text style={styles.hint}>{t('signIn.loadingAccounts')}</Text> : null}
            {groups.map((g) => (
              <View key={g.group} style={styles.group} testID={`group-${g.group}`}>
                <View style={styles.groupHead}>
                  <View style={styles.groupTitleRow}>
                    <Text style={styles.groupTitle}>{t(`groups.${g.group}`)}</Text>
                    <Text style={styles.groupHint}>{t('signIn.accounts', { n: g.accounts.length })}</Text>
                  </View>
                  <Text style={styles.groupHint}>
                    {t(`groupHint.${g.group}`)}
                  </Text>
                </View>
                <View style={styles.cards}>
                  {g.accounts.map((a) => (
                    <AccountCard key={a.username} a={a} selected={picked?.username === a.username} onPick={pick} />
                  ))}
                </View>
              </View>
            ))}
          </>
        )}
      </View>
    </ScrollView>
  );
}


const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  layout: {
    flexDirection: { xs: 'column', xl: 'row' },
    gap: { xs: 20, xl: 40 },
    padding: { xs: 16, md: 24, xl: 40 },
    minHeight: '100%',
  },
  left: {
    width: { xs: '100%', xl: 400 },
    gap: 20,
    alignSelf: 'flex-start',
  },
  right: { flex: 1, gap: 16, minWidth: 0 },
  brandRow: { flexDirection: 'row', alignItems: 'center', gap: 14 },
  wordmark: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 34, letterSpacing: 0.5 },
  tagline: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 15 },
  banner: {
    borderLeftWidth: 3,
    borderLeftColor: theme.rag.warn,
    backgroundColor: theme.colors.panel,
    paddingVertical: 8,
    paddingHorizontal: 12,
    borderRadius: theme.radius.tile,
  },
  bannerText: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13 },
  form: {
    backgroundColor: theme.colors.panel,
    borderWidth: 1,
    borderColor: theme.colors.rule,
    borderRadius: theme.radius.panel,
    padding: 20,
    gap: 6,
  },
  formTitle: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 20, marginBottom: 6 },
  label: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 12, marginTop: 6 },
  input: {
    minHeight: 44,
    borderWidth: 1,
    borderColor: theme.colors.rule,
    borderRadius: theme.radius.tile,
    backgroundColor: theme.colors.well,
    color: theme.colors.text,
    fontFamily: theme.font.sans,
    fontSize: 15,
    paddingHorizontal: 12,
    _web: { _focus: { outlineColor: theme.focus, outlineWidth: 2, outlineStyle: 'solid' } },
  },
  codeInput: { fontFamily: theme.font.mono, fontSize: 22, letterSpacing: 6 },
  error: { color: theme.rag.crit, fontFamily: theme.font.sans, fontSize: 13, marginTop: 6 },
  hint: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 13 },
  button: {
    marginTop: 14,
    minHeight: 46,
    borderRadius: theme.radius.tile,
    backgroundColor: theme.colors.text,
    alignItems: 'center',
    justifyContent: 'center',
    _web: { _focus: { outlineColor: theme.focus, outlineWidth: 2, outlineStyle: 'solid', outlineOffset: 2 } },
  },
  buttonDisabled: { opacity: 0.45 },
  buttonText: { color: theme.colors.ink, fontFamily: theme.font.sansSemi, fontSize: 15 },
  linkButton: { minHeight: 44, justifyContent: 'center', alignSelf: 'flex-start' },
  link: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 14, textDecorationLine: 'underline' },
  secretBox: { gap: 2, paddingVertical: 6 },
  secret: { color: theme.colors.text, fontFamily: theme.font.mono, fontSize: 13 },
  pickHead: { gap: 4 },
  pickTitle: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 20 },
  filters: { flexDirection: { xs: 'column', md: 'row' }, gap: 10, alignItems: { xs: 'stretch', md: 'center' } },
  chips: { flexDirection: 'row', flexWrap: 'wrap', gap: 6 },
  chip: {
    minHeight: 36,
    minWidth: 44,
    paddingHorizontal: 12,
    borderRadius: theme.radius.tile,
    borderWidth: 1,
    borderColor: theme.colors.rule,
    alignItems: 'center',
    justifyContent: 'center',
  },
  chipActive: { backgroundColor: theme.colors.text, borderColor: theme.colors.text },
  chipText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  chipTextActive: { color: theme.colors.ink },
  search: { flex: { xs: 0, md: 1 }, maxWidth: { md: 320 } },
  group: { gap: 8 },
  groupHead: { gap: 2, borderBottomWidth: 1, borderBottomColor: theme.colors.rule, paddingBottom: 6 },
  groupTitleRow: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'baseline', gap: 8 },
  groupTitle: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 16 },
  groupHint: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  cards: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  card: {
    flexBasis: { xs: '100%', md: '31%', xxl: '19%' },
    flexGrow: 1,
    maxWidth: { md: 360 },
    minHeight: 92,
    padding: 10,
    gap: 2,
    backgroundColor: theme.colors.panel,
    borderWidth: 1,
    borderColor: theme.colors.rule,
    borderRadius: theme.radius.tile,
    _web: { _focus: { outlineColor: theme.focus, outlineWidth: 2, outlineStyle: 'solid' } },
  },
  cardSelected: { borderColor: theme.focus, borderWidth: 2, padding: 9 },
  cardName: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 14 },
  cardUser: { color: theme.colors.textDim, fontFamily: theme.font.mono, fontSize: 12 },
  cardFoot: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, marginTop: 'auto', paddingTop: 4 },
  cardScope: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  cardMfa: { color: theme.rag.warn, fontFamily: theme.font.sansMedium, fontSize: 12 },
}));


/** Demo only: live current code for the demo secret + one-click fill (no authenticator app needed on stage). */
function DemoCode({ secret, onUse }: { secret: string; onUse: (c: string) => void }) {
  const [cur, setCur] = useState<{ code: string; secondsLeft: number } | null>(null);
  useEffect(() => {
    let alive = true;
    const tick = async () => {
      const r = await demoTotp(secret);
      if (alive) setCur(r);
    };
    void tick();
    const id = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [secret]);
  if (!cur) return null;
  return (
    <View style={{ flexDirection: 'row', alignItems: 'center', gap: 12, marginTop: 8 }} testID="demo-totp">
      <Text style={{ color: '#E9CF7A', fontSize: 22, fontVariant: ['tabular-nums'], letterSpacing: 2 }}>{cur.code}</Text>
      <Text style={{ color: '#9C9483', fontSize: 12 }}>{'current code, ' + cur.secondsLeft + ' s left'}</Text>
      <Pressable onPress={() => onUse(cur.code)} accessibilityRole="button" testID="use-demo-code"
        style={{ minHeight: 36, paddingHorizontal: 12, justifyContent: 'center', borderWidth: 1, borderColor: '#D4AF37', borderRadius: 3 }}>
        <Text style={{ color: '#D4AF37', fontSize: 13 }}>Use this code</Text>
      </Pressable>
    </View>
  );
}
