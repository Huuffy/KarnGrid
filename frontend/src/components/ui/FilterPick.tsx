/**
 * Column filter: a compact control that opens a searchable list of values (with counts). Works on web and phone
 * (React Native Modal). `value` null = no filter. Optional free-text mode for columns like model or device id.
 */
import { useMemo, useState } from 'react';
import { Modal, Pressable, ScrollView, Text, TextInput, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

export interface PickOption { value: string; label?: string; n?: number }

export function FilterPick({ label, value, options, onChange, width, testID, freeText }: {
  label: string; value: string | null; options?: PickOption[]; onChange: (v: string | null) => void;
  width?: number; testID?: string; freeText?: string;
}) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  const shown = useMemo(() => {
    const f = q.trim().toLowerCase();
    return (options ?? []).filter((o) => !f || (o.label ?? o.value).toLowerCase().includes(f)).slice(0, 300);
  }, [options, q]);
  const cur = options?.find((o) => o.value === value);
  const text = value == null ? 'All' : cur?.label ?? value;
  return (
    <>
      <Pressable onPress={() => { setQ(''); setOpen(true); }} style={[styles.box, value != null && styles.boxOn, width ? { width } : null]}
        accessibilityRole="button" accessibilityLabel={`Filter ${label}: ${text}`} testID={testID}>
        <Text style={[styles.boxText, value != null && styles.boxTextOn]} numberOfLines={1}>{text}</Text>
        <Text style={styles.caret}>▾</Text>
      </Pressable>
      <Modal visible={open} transparent animationType="fade" onRequestClose={() => setOpen(false)}>
        <Pressable style={styles.backdrop} onPress={() => setOpen(false)} accessibilityLabel="Close">
          <Pressable style={styles.sheet} onPress={() => undefined}>
            <Text style={styles.title}>{`Filter by ${label.toLowerCase()}`}</Text>
            <TextInput value={q} onChangeText={setQ} autoFocus placeholder={freeText ?? 'Type to search'} placeholderTextColor="#8A8478"
              style={styles.search} testID={testID ? `${testID}-search` : undefined}
              onSubmitEditing={() => { if (freeText && q.trim()) { onChange(q.trim()); setOpen(false); } }} />
            {freeText && q.trim() ? (
              <Pressable onPress={() => { onChange(q.trim()); setOpen(false); }} style={styles.opt} accessibilityRole="button">
                <Text style={styles.optText}>{`Contains “${q.trim()}”`}</Text>
              </Pressable>
            ) : null}
            <ScrollView style={{ maxHeight: 380 }}>
              <Pressable onPress={() => { onChange(null); setOpen(false); }} style={[styles.opt, value == null && styles.optOn]} accessibilityRole="button">
                <Text style={styles.optText}>All</Text>
              </Pressable>
              {shown.map((o) => (
                <Pressable key={o.value} onPress={() => { onChange(o.value); setOpen(false); }} style={[styles.opt, value === o.value && styles.optOn]}
                  accessibilityRole="button" testID={testID ? `${testID}-opt` : undefined}>
                  <Text style={styles.optText} numberOfLines={1}>{o.label ?? o.value}</Text>
                  {o.n != null ? <Text style={styles.optN}>{o.n.toLocaleString('en-IN')}</Text> : null}
                </Pressable>
              ))}
            </ScrollView>
          </Pressable>
        </Pressable>
      </Modal>
    </>
  );
}

const styles = StyleSheet.create((theme) => ({
  box: { flexDirection: 'row', alignItems: 'center', gap: 4, height: 28, paddingHorizontal: 8, borderWidth: 1, borderColor: theme.colors.rule, backgroundColor: theme.colors.panel },
  boxOn: { borderColor: theme.gold.base, backgroundColor: theme.colors.well },
  boxText: { flex: 1, color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12 },
  boxTextOn: { color: theme.colors.text, fontFamily: theme.font.sansMedium },
  caret: { color: theme.colors.textDim, fontSize: 10 },
  backdrop: { flex: 1, backgroundColor: 'rgba(0,0,0,0.55)', alignItems: 'center', justifyContent: 'center', padding: 16 },
  sheet: { width: '100%', maxWidth: 420, gap: 8, padding: 14, backgroundColor: theme.colors.panel, borderWidth: 1, borderColor: theme.colors.rule },
  title: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 15 },
  search: { color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13, borderWidth: 1, borderColor: theme.colors.rule, paddingHorizontal: 10, paddingVertical: 7, backgroundColor: theme.colors.ink },
  opt: { flexDirection: 'row', alignItems: 'center', gap: 8, paddingVertical: 8, paddingHorizontal: 6, borderBottomWidth: 1, borderBottomColor: theme.colors.rule },
  optOn: { backgroundColor: theme.colors.well },
  optText: { flex: 1, color: theme.colors.text, fontFamily: theme.font.sans, fontSize: 13 },
  optN: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 12, fontVariant: ['tabular-nums'] },
}));
