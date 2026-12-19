import { Text, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { useT } from '../../i18n';
import { ragColor, ragGlyph, type Rag } from '../../theme/tokens';

/** RAG is never colour alone: glyph + label + colour. Grey reads "Not evaluated", never green. */
export function RagMark({ rag, reason, compact }: { rag: Rag; reason?: string; compact?: boolean }) {
  const t = useT();
  const color = ragColor(rag);
  return (
    <View
      style={styles.row}
      accessibilityLabel={`${t(`rag.${rag}`)}${reason ? `: ${reason}` : ''}`}
      testID={`rag-${rag}`}
    >
      <Text style={[styles.glyph, { color }]}>{ragGlyph(rag)}</Text>
      {compact ? null : <Text style={styles.label}>{t(`rag.${rag}`)}</Text>}
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  row: { flexDirection: 'row', alignItems: 'center', gap: 6 },
  glyph: { fontSize: 13, lineHeight: 16 },
  label: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: theme.type.meta },
}));
