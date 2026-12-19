import { isAxiosError } from 'axios';
import { useState } from 'react';
import { Modal, Pressable, Text, TextInput, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';
import { create } from 'zustand';

import { identityApi } from '../../lib/api/ops';
import { useSession } from '../../stores/session';

/**
 * RFC 9470 step-up. Sensitive actions (quarantine, apply fix, approve diversion, CERT-In submit, ...)
 * answer 401 insufficient_user_authentication; `withStepUp` asks for the password (or TOTP for MFA users),
 * swaps in the stepped-up access token (memory only) and retries the action once.
 */
interface StepUpState {
  open: boolean;
  resolve: ((ok: boolean) => void) | null;
  ask: () => Promise<boolean>;
  close: (ok: boolean) => void;
}

const useStepUp = create<StepUpState>((set, get) => ({
  open: false,
  resolve: null,
  ask: () => new Promise<boolean>((resolve) => set({ open: true, resolve })),
  close: (ok) => {
    get().resolve?.(ok);
    set({ open: false, resolve: null });
  },
}));

function needsStepUp(e: unknown): boolean {
  return isAxiosError(e) && e.response?.status === 401 &&
    String(e.response.headers?.['www-authenticate'] ?? e.response.data?.detail ?? '').includes('insufficient_user_authentication') ||
    (isAxiosError(e) && e.response?.data?.detail === 'step_up_required');
}

export async function withStepUp<T>(action: () => Promise<T>): Promise<T> {
  try {
    return await action();
  } catch (e) {
    if (!needsStepUp(e)) throw e;
    const ok = await useStepUp.getState().ask();
    if (!ok) throw e;
    return await action();
  }
}

export function StepUpDialog() {
  const { open, close } = useStepUp();
  const mfa = useSession((s) => Boolean((s.user as { mfa_enabled?: boolean } | null)?.mfa_enabled));
  const [secret, setSecret] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    setBusy(true);
    setErr(null);
    try {
      const r = await identityApi.stepUp(mfa ? { code: secret } : { password: secret });
      useSession.getState().setAccessToken(r.access_token);
      setSecret('');
      close(true);
    } catch {
      setErr(mfa ? 'That code did not verify. Use the current 6-digit code.' : 'That password did not verify.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal visible={open} transparent animationType="fade" onRequestClose={() => close(false)}>
      <View style={styles.backdrop}>
        <View style={styles.card} role="dialog" aria-label="Confirm it is you">
          <Text style={styles.title}>Confirm it is you</Text>
          <Text style={styles.body}>
            This action changes live systems, so it needs a fresh check. It is recorded in the audit log.
          </Text>
          <TextInput
            value={secret}
            onChangeText={setSecret}
            secureTextEntry={!mfa}
            keyboardType={mfa ? 'number-pad' : 'default'}
            placeholder={mfa ? '6-digit code' : 'Password'}
            style={styles.input}
            autoFocus
            onSubmitEditing={submit}
            testID="stepup-input"
          />
          {err ? <Text style={styles.err}>{err}</Text> : null}
          <View style={styles.row}>
            <Pressable onPress={() => close(false)} style={styles.btn} accessibilityRole="button">
              <Text style={styles.btnText}>Cancel</Text>
            </Pressable>
            <Pressable onPress={submit} disabled={busy || !secret} style={[styles.btn, styles.primary]} accessibilityRole="button" testID="stepup-confirm">
              <Text style={[styles.btnText, styles.primaryText]}>{busy ? 'Checking…' : 'Confirm'}</Text>
            </Pressable>
          </View>
        </View>
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create((theme) => ({
  backdrop: { flex: 1, backgroundColor: 'rgba(5,12,20,0.7)', alignItems: 'center', justifyContent: 'center', padding: 16 },
  card: { width: '100%', maxWidth: 420, backgroundColor: theme.colors.panel, borderRadius: theme.radius.panel, borderWidth: 1,
          borderColor: theme.colors.rule, padding: 20, gap: 12 },
  title: { color: theme.colors.text, fontFamily: theme.font.sansSemi, fontSize: 18 },
  body: { color: theme.colors.textDim, fontFamily: theme.font.sans, fontSize: 14, lineHeight: 20 },
  input: { borderWidth: 1, borderColor: theme.colors.rule, borderRadius: theme.radius.tile, color: theme.colors.text,
           fontFamily: theme.font.sans, fontSize: 15, paddingHorizontal: 12, minHeight: 44, backgroundColor: theme.colors.well },
  err: { color: '#E5484D', fontFamily: theme.font.sans, fontSize: 13 },
  row: { flexDirection: 'row', justifyContent: 'flex-end', gap: 8 },
  btn: { minHeight: 44, paddingHorizontal: 16, justifyContent: 'center', borderRadius: theme.radius.tile, borderWidth: 1,
         borderColor: theme.colors.rule },
  btnText: { color: theme.colors.text, fontFamily: theme.font.sansMedium, fontSize: 14 },
  primary: { backgroundColor: theme.focus, borderColor: theme.focus },
  primaryText: { color: '#000000' },
}));
