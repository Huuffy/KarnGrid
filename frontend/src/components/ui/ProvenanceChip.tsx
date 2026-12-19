import { Text, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { useT } from '../../i18n';
import type { Provenance } from '../../lib/api/types';

/**
 * Provenance as a visual property: filled = live, filled with a clock notch = historical,
 * outlined = replayed, dotted outline = simulated, dashed with a hollow dot = inferred.
 */
export function ProvenanceChip({ kind, detail }: { kind: Provenance; detail?: string }) {
  const t = useT();
  styles.useVariants({ kind });
  return (
    <View
      style={styles.chip}
      accessibilityLabel={`${t(`prov.${kind}`)}${detail ? `, ${detail}` : ''}`}
      testID={`prov-${kind}`}
    >
      {kind === 'historical' ? <View style={styles.notch} /> : null}
      {kind === 'inferred' ? <View style={styles.hollow} /> : null}
      <Text style={styles.label} numberOfLines={1}>
        {t(`prov.${kind}`)}
        {detail ? <Text style={styles.detail}>{`  ${detail}`}</Text> : null}
      </Text>
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  chip: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    height: 22,
    paddingHorizontal: 8,
    borderRadius: theme.radius.tile,
    borderWidth: 1,
    alignSelf: 'flex-start',
    overflow: 'hidden',
    variants: {
      kind: {
        live: { backgroundColor: theme.colors.text, borderColor: theme.colors.text },
        historical: { backgroundColor: theme.colors.rule, borderColor: theme.colors.rule },
        replayed: { backgroundColor: 'transparent', borderColor: theme.colors.textDim, borderStyle: 'solid' },
        simulated: { backgroundColor: 'transparent', borderColor: theme.colors.textDim, borderStyle: 'dotted' },
        inferred: { backgroundColor: 'transparent', borderColor: theme.colors.textDim, borderStyle: 'dashed' },
      },
    },
  },
  notch: {
    position: 'absolute',
    left: 0,
    top: 0,
    width: 6,
    height: 6,
    borderBottomRightRadius: 6,
    backgroundColor: theme.colors.textDim,
  },
  hollow: {
    width: 7,
    height: 7,
    borderRadius: 4,
    borderWidth: 1.5,
    borderColor: theme.colors.textDim,
  },
  label: {
    fontFamily: theme.font.sansMedium,
    fontSize: theme.type.meta,
    variants: {
      kind: {
        live: { color: theme.colors.ink },
        historical: { color: theme.colors.text },
        replayed: { color: theme.colors.text },
        simulated: { color: theme.colors.text },
        inferred: { color: theme.colors.text },
      },
    },
  },
  detail: {
    fontFamily: theme.font.sans,
    variants: {
      kind: {
        live: { color: theme.colors.panel },
        historical: { color: theme.colors.textDim },
        replayed: { color: theme.colors.textDim },
        simulated: { color: theme.colors.textDim },
        inferred: { color: theme.colors.textDim },
      },
    },
  },
}));
