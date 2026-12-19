/**
 * The attack console's output, shown as a terminal: the command that ran, then its lines coloured by their tag
 * ([*] info, [>] step, [+] frame sent, [x] refused by isolation, [!] problem, [=] summary). Follows the tail unless the
 * reader scrolls up.
 */
import { type ComponentRef, useEffect, useRef } from 'react';
import { ScrollView, Text, View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

export function Terminal({ command, lines, running, height = 420 }: { command?: string; lines: string[]; running: boolean; height?: number }) {
  const { theme } = useUnistyles();
  const ref = useRef<ComponentRef<typeof ScrollView>>(null);
  const stick = useRef(true);
  useEffect(() => {
    if (stick.current) ref.current?.scrollToEnd({ animated: false });
  }, [lines.length]);
  const colour = (l: string) => {
    const t = l.trimStart().slice(0, 3);
    if (t === '[x]') return theme.rag.ok;          // the defence held: isolation refused the frame
    if (t === '[+]') return theme.rag.crit;        // attack traffic reaching the target
    if (t === '[>]') return theme.gold.text;
    if (t === '[!]') return theme.rag.warn;
    if (t === '[=]') return '#9FE3B8';
    if (l.startsWith('---') || l.startsWith('karna-attack')) return theme.colors.textDim;
    return '#C9D1D9';
  };
  return (
    <View style={[styles.box, { height }]} testID="attack-terminal">
      <View style={styles.bar}>
        <View style={[styles.dot, { backgroundColor: '#FF5F56' }]} />
        <View style={[styles.dot, { backgroundColor: '#FFBD2E' }]} />
        <View style={[styles.dot, { backgroundColor: '#27C93F' }]} />
        <Text style={styles.barText} numberOfLines={1}>attack console · runs on the Karñ server · replays on the digital twin</Text>
        <Text style={[styles.barText, { color: running ? theme.rag.crit : theme.colors.textDim }]}>{running ? '● running' : '○ idle'}</Text>
      </View>
      <ScrollView ref={ref} style={styles.scroll} contentContainerStyle={{ padding: 12 }}
        onScroll={(e) => {
          const { contentOffset, contentSize, layoutMeasurement } = e.nativeEvent;
          stick.current = contentOffset.y + layoutMeasurement.height >= contentSize.height - 30;
        }} scrollEventThrottle={100}>
        {command ? <Text style={styles.line}><Text style={{ color: theme.rag.ok }}>karna@soc</Text><Text style={{ color: '#C9D1D9' }}>{':~$ '}</Text><Text style={{ color: '#FFFFFF' }}>{`.venv\\Scripts\\python ${command}`}</Text></Text> : (
          <Text style={[styles.line, { color: theme.colors.textDim }]}>Pick an attack above and press Launch. The command and everything it does appear here.</Text>
        )}
        {lines.map((l, i) => <Text key={i} style={[styles.line, { color: colour(l) }]} selectable>{l || ' '}</Text>)}
        {running ? <Text style={[styles.line, { color: '#C9D1D9' }]}>▌</Text> : null}
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  box: { backgroundColor: '#0B0E14', borderWidth: 1, borderColor: theme.colors.rule, borderRadius: 6, overflow: 'hidden' },
  bar: { flexDirection: 'row', alignItems: 'center', gap: 6, paddingHorizontal: 10, paddingVertical: 7, backgroundColor: '#151A23',
    borderBottomWidth: 1, borderBottomColor: '#232A36' },
  dot: { width: 10, height: 10, borderRadius: 5 },
  barText: { marginLeft: 8, color: theme.colors.textDim, fontFamily: theme.font.mono, fontSize: 11, flexShrink: 1 },
  scroll: { flex: 1 },
  line: { fontFamily: theme.font.mono, fontSize: 12, lineHeight: 18 },
}));
