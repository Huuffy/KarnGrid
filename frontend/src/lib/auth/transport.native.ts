import * as SecureStore from 'expo-secure-store';

import type { RefreshTransport } from './transport.types';

export const REFRESH_KEY = 'krn_rt';
const opts: SecureStore.SecureStoreOptions = {
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
};

/** Native: refresh token in SecureStore, sent in the body with `X-Client: native`. */
export const transport: RefreshTransport = {
  kind: 'native',
  baseHeaders: { 'X-Client': 'native' },
  async refreshRequest() {
    const token = await SecureStore.getItemAsync(REFRESH_KEY, opts);
    if (!token) return null;
    return { headers: {}, data: { refresh_token: token } };
  },
  async persist(res) {
    if (res.refresh_token) await SecureStore.setItemAsync(REFRESH_KEY, res.refresh_token, opts);
  },
  async clear() {
    await SecureStore.deleteItemAsync(REFRESH_KEY, opts);
  },
};
