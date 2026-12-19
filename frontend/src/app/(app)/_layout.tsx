import { useQueryClient } from '@tanstack/react-query';
import { Redirect, Slot, router, usePathname } from 'expo-router';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { StyleSheet, UnistylesRuntime, useUnistyles } from 'react-native-unistyles';

import { KarnLogo } from '../../components/ui/KarnLogo';
import { TARGETS, useTarget } from '../../stores/target';
import { StepUpDialog } from '../../components/ui/StepUp';
import { useLocaleStore, useT } from '../../i18n';
import { auth } from '../../lib/api/client';
import { useSession } from '../../stores/session';

function Shell() {
  const t = useT();
  const { theme, rt } = useUnistyles();
  const user = useSession((s) => s.user)!;
  const toggleLocale = useLocaleStore((s) => s.toggle);
  const qc = useQueryClient();
  const target = useTarget((s) => s.target);
  const setTarget = useTarget((s) => s.setTarget);
  const path = usePathname();
  const phone = rt.breakpoint === 'xs';
  const perms = new Set(user.permissions);
  const NAV: Array<{ href: string; key: string; short?: string; glyph: string; group: string }> = [
    { href: '/', key: 'nav.command', glyph: '◎', group: 'Operate' },
    ...(perms.has('hierarchy:read') ? [{ href: '/grid', key: 'nav.grid', short: 'nav.gridHier', glyph: '⌬', group: 'Operate' }] : []),
    ...(perms.has('cyberalert:read') || perms.has('alert:read') ? [{ href: '/respond', key: 'nav.respond', glyph: '◆', group: 'Operate' }] : []),
    ...(perms.has('task:read') ? [{ href: '/maintenance', key: 'nav.maintenance', glyph: '▥', group: 'Operate' }] : []),
    ...(perms.has('cyberalert:read') && perms.has('attack:launch') ? [{ href: '/live', key: 'nav.live', short: 'nav.liveShort', glyph: '▶', group: 'Cyber' }] : []),
    ...(perms.has('cyberalert:read') ? [{ href: '/attacks', key: 'nav.attacks', short: 'nav.attacksShort', glyph: '⚔', group: 'Cyber' }] : []),
    ...(perms.has('risk:read') ? [{ href: '/paths', key: 'nav.paths', glyph: '⤳', group: 'Cyber' }] : []),
    ...(perms.has('cyber:read') ? [{ href: '/vulns', key: 'nav.vulns', glyph: '⚠', group: 'Cyber' }] : []),
    ...(perms.has('incident:read') ? [{ href: '/certin', key: 'nav.certin', glyph: '§', group: 'Cyber' }] : []),
    ...(perms.has('asset:read') ? [{ href: '/register', key: 'nav.assets', short: 'nav.assetsShort', glyph: '▤', group: 'Assure' }] : []),
    ...(perms.has('compliance:read') ? [{ href: '/compliance', key: 'nav.complianceShort', glyph: '✓', group: 'Assure' }] : []),
    ...(perms.has('cyberalert:read') ? [{ href: '/judge', key: 'nav.assurance', glyph: '⚖', group: 'Assure' }] : []),
    ...(perms.has('audit:read') || perms.has('security:read') || perms.has('ledger:read') ? [{ href: '/security', key: 'nav.security', glyph: '⛨', group: 'Assure' }] : []),
    ...(perms.has('audit:read') && user.scope.level === 'national' ? [{ href: '/audit', key: 'nav.audit', glyph: '☰', group: 'Assure' }] : []),
    ...(perms.has('risk:read') ? [{ href: '/memory', key: 'nav.memory', short: 'nav.memoryShort', glyph: '◷', group: 'Grid analytics' }] : []),
    ...(perms.has('risk:read') ? [{ href: '/forecast', key: 'nav.gridops', short: 'nav.gridShort', glyph: '∿', group: 'Grid analytics' }] : []),
  ];
  const groups = [...new Set(NAV.map((x) => x.group))];

  const signOut = async () => {
    await auth.logout();
    qc.clear();
  };
  const toggleTheme = () => UnistylesRuntime.setTheme(rt.themeName === 'dark' ? 'light' : 'dark');

  const scopeText =
    user.scope.level === 'national'
      ? t('scope.national')
      : t(`scope.${user.scope.level}`, { code: user.scope.code });

  const labUrl = process.env.EXPO_PUBLIC_LAB_URL;
  const actions = (
    <>
      {labUrl ? (
        <Pressable onPress={() => { if (typeof window !== 'undefined') window.open(labUrl, '_blank', 'noopener'); }} style={styles.action}
          accessibilityRole="link" accessibilityLabel="Open the attack simulation lab" testID="open-lab">
          <Text style={styles.actionText}>↗</Text>
          {phone ? null : <Text style={styles.actionLabel}>Simulation lab</Text>}
        </Pressable>
      ) : null}
      <Pressable onPress={toggleTheme} style={styles.action} accessibilityRole="button" accessibilityLabel={t('nav.theme')}>
        <Text style={styles.actionText}>{rt.themeName === 'dark' ? '☀' : '☾'}</Text>
        {phone ? null : <Text style={styles.actionLabel}>{t('nav.theme')}</Text>}
      </Pressable>
      <Pressable onPress={toggleLocale} style={styles.action} accessibilityRole="button" testID="toggle-language">
        <Text style={styles.actionLabel}>{t('nav.language')}</Text>
      </Pressable>
      <Pressable onPress={signOut} style={styles.action} accessibilityRole="button" testID="sign-out">
        <Text style={styles.actionLabel}>{t('nav.signOut')}</Text>
      </Pressable>
    </>
  );

  if (phone) {
    return (
      <View style={styles.phone}>
        <View style={styles.phoneTop}>{actions}</View>
        <View style={styles.phoneBody}>
          <Slot />
        </View>
        <View style={styles.tabs} role="tablist">
          {NAV.map((n) => (
            <Pressable key={n.href} onPress={() => router.navigate(n.href as never)} style={styles.tab} role="tab" aria-selected={path === n.href}>
                <Text style={[styles.tabGlyph, path === n.href && { color: theme.focus }]}>{n.glyph}</Text>
                <Text style={styles.tabLabel} numberOfLines={1}>{t((n as { short?: string }).short ?? n.key)}</Text>
              </Pressable>
          ))}
        </View>
      </View>
    );
  }

  return (
    <View style={styles.desktop}>
      <ScrollView style={styles.sidebar} contentContainerStyle={styles.sideInner} role="navigation">
        <View style={styles.brand}>
          <KarnLogo height={34} textColor={theme.colors.text} />
        </View>
        <View style={styles.user} testID="current-user">
          <Text style={styles.userName}>{user.display_name}</Text>
          <Text style={styles.userMeta}>{user.username}</Text>
          <Text style={styles.userMeta}>{scopeText}</Text>
        </View>
        <View style={styles.nav}>
          {groups.map((g) => (
            <View key={g} style={styles.navGroup}>
              <Text style={styles.navHeading}>{g}</Text>
              {NAV.filter((n) => n.group === g).map((n) => {
                const active = n.href === '/' ? path === '/' : path.startsWith(n.href);
                return (
                  <Pressable key={n.href} onPress={() => router.navigate(n.href as never)} style={[styles.navItem, active && styles.navActive]}
                    aria-current={active ? 'page' : undefined}>
                    <Text style={[styles.navGlyph, active && { color: theme.focus }]}>{n.glyph}</Text>
                    <Text style={styles.navText} numberOfLines={1}>{t(n.key)}</Text>
                  </Pressable>
                );
              })}
            </View>
          ))}
        </View>
        <View style={styles.targets} accessibilityLabel="Target focus">
          <Text style={styles.userMeta}>Show which city system</Text>
          <View style={styles.chips}>
            {TARGETS.map((x) => (
              <Pressable key={x.key} onPress={() => setTarget(x.key)} accessibilityRole="button" aria-pressed={target === x.key}
                accessibilityHint={x.about}
                testID={'target-chip-' + x.key}
                style={[styles.chip, target === x.key && { borderColor: x.hue, backgroundColor: theme.colors.well }]}>
                <View style={[styles.chipDot, { backgroundColor: x.hue }]} />
                <Text style={styles.chipText}>{x.plain}</Text>
              </Pressable>
            ))}
          </View>
        </View>
        <View style={styles.sideFoot}>{actions}</View>
      </ScrollView>
      <View style={styles.content}>
        <Slot />
      </View>
    </View>
  );
}

export default function AppLayout() {
  const status = useSession((s) => s.status);
  if (status === 'booting') return <View style={styles.boot} testID="booting" />;
  if (status === 'signedOut') return <Redirect href="/sign-in" />;
  return (
    <>
      <Shell />
      <StepUpDialog />
    </>
  );
}

const styles = StyleSheet.create((theme, rt) => ({
  boot: { flex: 1, backgroundColor: theme.colors.ink },
  desktop: { flex: 1, flexDirection: 'row', backgroundColor: theme.colors.ink },
  sidebar: {
    width: { md: 210, xxl: 240 },
    flexGrow: 0,
    borderRightWidth: 1,
    borderRightColor: theme.colors.rule,
    backgroundColor: theme.colors.panel,
  },
  sideInner: { paddingVertical: 14, paddingHorizontal: 12, gap: 14 },
  brand: { flexDirection: 'row', alignItems: 'center', gap: 10 },
  brandText: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 20, letterSpacing: 0.5 },
  user: { gap: 2, paddingBottom: 12, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  userName: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13 },
  userMeta: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  nav: { gap: 10 },
  navGroup: { gap: 1 },
  navHeading: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 11, paddingHorizontal: 10, paddingBottom: 2 },
  navItem: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
    minHeight: 32,
    paddingHorizontal: 10,
    borderRadius: theme.radius.tile,
  },
  navActive: { backgroundColor: theme.colors.well },
  navGlyph: { color: theme.colors.textDim, fontSize: 16 },
  navText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 13, flexShrink: 1 },
  sideFoot: { gap: 2 },
  targets: { gap: 6 },
  chips: { flexDirection: 'row', flexWrap: 'wrap', gap: 6 },
  chip: { flexDirection: 'row', alignItems: 'center', gap: 5, minHeight: 32, paddingHorizontal: 8, borderRadius: 16, borderWidth: 1, borderColor: theme.colors.rule },
  chipDot: { width: 8, height: 8, borderRadius: 4 },
  chipText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 12 },
  action: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    minHeight: { xs: 44, md: 32 },
    minWidth: 44,
    paddingHorizontal: 10,
    justifyContent: { xs: 'center', md: 'flex-start' },
  },
  actionText: { color: theme.colors.text, fontSize: 16 },
  actionLabel: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 13 },
  content: { flex: 1, minWidth: 0 },
  phone: { flex: 1, backgroundColor: theme.colors.ink },
  phoneTop: { flexDirection: 'row', justifyContent: 'flex-end', gap: 4, paddingHorizontal: 8, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  phoneBody: { flex: 1 },
  tabs: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-around',
    borderTopWidth: 1,
    borderTopColor: theme.colors.rule,
    backgroundColor: theme.colors.panel,
    paddingBottom: rt.insets.bottom,
  },
  tab: { alignItems: 'center', justifyContent: 'center', minHeight: 52, minWidth: 64 },
  tabGlyph: { color: theme.colors.textDim, fontSize: 18 },
  tabLabel: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 11 },
}));
