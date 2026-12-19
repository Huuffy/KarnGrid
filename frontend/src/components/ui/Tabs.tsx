/** Section tabs for merged screens: one job per screen, each view a tab. The selected tab is underlined in gold. */
import { useState, type ReactNode } from 'react';
import { Pressable, Text, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

export function Tabs({ tabs, initial = 0, testID }: { tabs: { label: string; render: () => ReactNode }[]; initial?: number; testID?: string }) {
  const [i, setI] = useState(initial);
  return (
    <View style={styles.wrap} testID={testID}>
      <View style={styles.bar} role="tablist">
        {tabs.map((t, k) => (
          <Pressable key={t.label} onPress={() => setI(k)} role="tab" aria-selected={k === i} style={[styles.tab, k === i && styles.on]}
            testID={`tab-${k}`}>
            <Text style={[styles.label, k === i && styles.labelOn]}>{t.label}</Text>
          </Pressable>
        ))}
      </View>
      <View style={styles.body}>{tabs[i].render()}</View>
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  wrap: { flex: 1, backgroundColor: theme.colors.ink },
  bar: { flexDirection: 'row', gap: 24, paddingHorizontal: { xs: 16, xl: 28 }, paddingTop: 16, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  tab: { paddingVertical: 10, borderBottomWidth: 2, borderBottomColor: 'transparent', marginBottom: -1 },
  on: { borderBottomColor: theme.gold.base },
  label: { color: theme.colors.textDim, fontFamily: theme.font.sansMedium, fontSize: 15 },
  labelOn: { color: theme.colors.text },
  body: { flex: 1 },
}));
