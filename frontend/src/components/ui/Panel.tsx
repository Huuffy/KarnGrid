import type { ReactNode } from 'react';
import { Text, View, type ViewStyle } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { useT } from '../../i18n';
import type { Provenance } from '../../lib/api/types';
import { ProvenanceChip } from './ProvenanceChip';

interface PanelProps {
  title: string;
  provenance?: Provenance;
  provenanceDetail?: string;
  /** a coloured system header bar (uppercase, read across the room); only for system panels */
  systemBar?: { label: string; color: string };
  aside?: ReactNode;
  /** loading: a skeleton in the panel's real layout (no spinners on the wall) */
  loading?: boolean;
  skeletonHeight?: number;
  error?: boolean;
  children?: ReactNode;
  style?: ViewStyle;
  testID?: string;
}

export function Panel({
  title,
  provenance,
  provenanceDetail,
  systemBar,
  aside,
  loading,
  skeletonHeight = 120,
  error,
  children,
  style,
  testID,
}: PanelProps) {
  const t = useT();
  return (
    <View style={[styles.panel, style]} testID={testID}>
      {systemBar ? (
        <View style={[styles.bar, { backgroundColor: systemBar.color }]} accessibilityLabel={systemBar.label} />
      ) : null}
      <View style={styles.head}>
        <Text style={styles.title} role="heading">
          {title}
        </Text>
        <View style={styles.headRight}>
          {aside}
          {provenance ? <ProvenanceChip kind={provenance} detail={provenanceDetail} /> : null}
        </View>
      </View>
      {loading ? (
        <View style={[styles.skeleton, { height: skeletonHeight }]} accessibilityLabel="loading" />
      ) : error ? (
        <Text style={styles.error}>{t('wall.loadFailed')}</Text>
      ) : (
        children
      )}
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  panel: {
    backgroundColor: theme.colors.panel,
    borderRadius: theme.radius.panel,
    borderWidth: 1,
    borderColor: theme.colors.rule,
    overflow: 'hidden',
  },
  bar: { height: 3 },
  head: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 12,
    paddingHorizontal: 14,
    paddingTop: 10,
    paddingBottom: 6,
  },
  headRight: { flexDirection: 'row', alignItems: 'center', gap: 8, flexShrink: 1 },
  title: {
    color: theme.colors.text,
    fontFamily: theme.font.sansSemi,
    fontSize: { xs: theme.type.title.xs, xl: theme.type.title.xl, xxl: theme.type.title.xxl },
    flexShrink: 1,
  },
  skeleton: {
    marginHorizontal: 14,
    marginBottom: 14,
    borderRadius: theme.radius.tile,
    backgroundColor: theme.colors.well,
  },
  error: {
    color: theme.colors.textDim,
    fontFamily: theme.font.sans,
    fontSize: theme.type.body.xl,
    paddingHorizontal: 14,
    paddingBottom: 14,
  },
}));
