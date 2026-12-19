/**
 * Gateway base URL. `EXPO_PUBLIC_API_BASE` wins (inlined at build time); otherwise the Caddy
 * gateway. For dev without Caddy, `.env.development` points at the Python dev gateway on
 * http://localhost:8000/api. Use the same host name as the page (localhost vs 127.0.0.1) so the
 * readable `krn_csrf` cookie is visible to the page on web.
 */
export const DEFAULT_API_BASE = 'https://localhost:8443/api';

export function resolveApiBase(envValue: string | undefined = process.env.EXPO_PUBLIC_API_BASE): string {
  const base = (envValue && envValue.trim()) || DEFAULT_API_BASE;
  return base.replace(/\/+$/, '');
}

export const API_BASE = resolveApiBase();
