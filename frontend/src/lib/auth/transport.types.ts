/**
 * How the refresh credential travels. Web: httpOnly `__Secure-krn_rt` cookie + `X-CSRF-Token`
 * header from the readable `krn_csrf` cookie. Native: refresh token in SecureStore, sent in the
 * body with `X-Client: native`. The access token is never persisted on either platform.
 */
export interface RefreshRequest {
  headers: Record<string, string>;
  data: Record<string, unknown>;
}

export interface RefreshTransport {
  kind: 'web' | 'native';
  /** headers sent on every request (native adds `X-Client: native`) */
  baseHeaders: Record<string, string>;
  /** null when there is no refresh credential to send, so no request is made */
  refreshRequest(): Promise<RefreshRequest | null>;
  /** store a rotated refresh token (native only; web relies on the cookie) */
  persist(res: { refresh_token?: string }): Promise<void>;
  clear(): Promise<void>;
}
