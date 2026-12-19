import { Text, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { rag } from '../../theme/tokens';

/** Priority uses the RAG scale plus shape, never colour alone. P1 filled diamond, P2 diamond outline,
 * P3 circle, P4 dot. */
const SHAPE = { P1: '◆', P2: '◇', P3: '●', P4: '·' } as const;
const COLOR = { P1: rag.crit, P2: rag.crit, P3: rag.warn, P4: rag.none } as const;

export function PriorityMark({ p, withLabel = true }: { p: keyof typeof SHAPE; withLabel?: boolean }) {
  return (
    <View style={styles.row} accessibilityLabel={`Priority ${p}`} testID={`prio-${p}`}>
      <Text style={[styles.glyph, { color: COLOR[p] }]}>{SHAPE[p]}</Text>
      {withLabel ? <Text style={[styles.label, { color: COLOR[p] }]}>{p}</Text> : null}
    </View>
  );
}

const SEV = { critical: 'P1', high: 'P2', medium: 'P3', low: 'P4', info: 'P4' } as const;
export function severityToPriority(s: string): keyof typeof SHAPE {
  return (SEV as Record<string, keyof typeof SHAPE>)[s] ?? 'P4';
}

const styles = StyleSheet.create((theme) => ({
  row: { flexDirection: 'row', alignItems: 'center', gap: 4, minWidth: 34 },
  glyph: { fontSize: 15, lineHeight: 18 },
  label: { fontFamily: theme.font.sansSemi, fontSize: 12, fontVariant: ['tabular-nums'] },
}));
