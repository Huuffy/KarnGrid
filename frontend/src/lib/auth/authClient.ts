import axios, {
  type AxiosAdapter,
  type AxiosError,
  type AxiosInstance,
  type InternalAxiosRequestConfig,
} from 'axios';

import type {
  AuthConfig,
  DemoAccount,
  LoginOk,
  LoginResponse,
  RefreshResponse,
  User,
} from '../api/types';
import type { SessionStore } from '../../stores/session';
import type { RefreshTransport } from './transport.types';

declare module 'axios' {
  interface AxiosRequestConfig {
    /** auth endpoints: no bearer header, no refresh-on-401 */
    _skipAuth?: boolean;
    /** set once the request has been replayed after a refresh */
    _retried?: boolean;
  }
}

export interface AuthClientOptions {
  baseURL: string;
  transport: RefreshTransport;
  session: SessionStore;
  /** injectable for tests */
  adapter?: AxiosAdapter;
}

export type AuthErrorKind = 'credentials' | 'mfa' | 'network' | 'server';

export class AuthError extends Error {
  constructor(
    public kind: AuthErrorKind,
    public status?: number,
  ) {
    super(kind);
  }
}

function classify(err: unknown, onAuthFail: AuthErrorKind): AuthError {
  const e = err as AxiosError;
  if (!e?.response) return new AuthError('network');
  const s = e.response.status;
  if (s === 400 || s === 401 || s === 403 || s === 422) return new AuthError(onAuthFail, s);
  return new AuthError('server', s);
}

export function createAuthClient({ baseURL, transport, session, adapter }: AuthClientOptions) {
  const http: AxiosInstance = axios.create({
    baseURL,
    timeout: 20_000,
    withCredentials: transport.kind === 'web',
    headers: { Accept: 'application/json', ...transport.baseHeaders },
    ...(adapter ? { adapter } : {}),
  });

  // Single-flight: concurrent 401s share one refresh request.
  let inflight: Promise<string | null> | null = null;

  async function doRefresh(): Promise<string | null> {
    try {
      const req = await transport.refreshRequest();
      if (!req) return null;
      const res = await http.post<RefreshResponse>('/identity/auth/refresh', req.data, {
        headers: req.headers,
        _skipAuth: true,
      });
      await transport.persist(res.data);
      session.getState().setAccessToken(res.data.access_token);
      return res.data.access_token;
    } catch {
      return null;
    }
  }

  function refresh(): Promise<string | null> {
    if (!inflight) {
      inflight = doRefresh().finally(() => {
        inflight = null;
      });
    }
    return inflight;
  }

  http.interceptors.request.use((config: InternalAxiosRequestConfig) => {
    const token = session.getState().accessToken;
    if (token && !config._skipAuth) config.headers.set('Authorization', `Bearer ${token}`);
    return config;
  });

  http.interceptors.response.use(undefined, async (error: AxiosError) => {
    const config = error.config;
    if (!config || error.response?.status !== 401 || config._skipAuth || config._retried) {
      throw error;
    }
    // A step-up 401 ("confirm it is you") is not an expired session: refreshing can't satisfy it, and a failed
    // refresh here used to sign the user out mid-action (CERT-In generate). Let withStepUp ask for the password.
    const challenge = String(error.response.headers?.['www-authenticate'] ?? '');
    const detail = (error.response.data as { detail?: unknown } | undefined)?.detail;
    if (challenge.includes('insufficient_user_authentication') || detail === 'step_up_required' ||
        (config.url ?? '').endsWith('/auth/step-up')) {
      throw error;
    }
    config._retried = true;
    const token = await refresh();
    if (!token) {
      await transport.clear();
      session.getState().signOut();
      throw error;
    }
    config.headers.set('Authorization', `Bearer ${token}`);
    return http.request(config);
  });

  async function completeLogin(data: LoginOk): Promise<User> {
    await transport.persist(data);
    session.getState().setSession(data.user, data.access_token);
    return data.user;
  }

  return {
    http,
    refresh,

    async getConfig(): Promise<AuthConfig> {
      const r = await http.get<AuthConfig>('/identity/auth/config', { _skipAuth: true });
      return r.data;
    },

    async getDemoAccounts(): Promise<DemoAccount[]> {
      const r = await http.get<DemoAccount[]>('/identity/auth/demo-accounts', { _skipAuth: true });
      return r.data;
    },

    /** Returns the user, or `{ mfaToken }` when a TOTP step is needed. */
    async login(username: string, password: string): Promise<User | { mfaToken: string }> {
      let data: LoginResponse;
      try {
        const r = await http.post<LoginResponse>(
          '/identity/auth/login',
          { username, password },
          { _skipAuth: true },
        );
        data = r.data;
      } catch (e) {
        throw classify(e, 'credentials');
      }
      if (data.status === 'mfa_required') return { mfaToken: data.mfa_token };
      return completeLogin(data);
    },

    async verifyMfa(mfaToken: string, code: string): Promise<User> {
      try {
        const r = await http.post<LoginOk>(
          '/identity/auth/mfa',
          { mfa_token: mfaToken, code },
          { _skipAuth: true },
        );
        return completeLogin(r.data);
      } catch (e) {
        throw classify(e, 'mfa');
      }
    },

    async me(): Promise<User> {
      const r = await http.get<User>('/identity/auth/me');
      return r.data;
    },

    /** On app start: try the refresh credential, then load the user. */
    async bootstrap(): Promise<User | null> {
      const token = await refresh();
      if (!token) {
        session.getState().signOut();
        return null;
      }
      try {
        const user = await this.me();
        session.getState().setUser(user);
        return user;
      } catch {
        session.getState().signOut();
        return null;
      }
    },

    async logout(): Promise<void> {
      try {
        const req = await transport.refreshRequest();
        await http.post('/identity/auth/logout', req?.data ?? {}, { headers: req?.headers });
      } catch {
        // signing out locally still matters if the server is unreachable
      } finally {
        await transport.clear();
        session.getState().signOut();
      }
    },
  };
}

export type AuthClient = ReturnType<typeof createAuthClient>;
