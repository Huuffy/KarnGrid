import type { RefreshTransport } from './transport.types';

export const CSRF_COOKIE = 'krn_csrf';

export function readCookie(name: string, cookieString?: string): string | null {
  const source = cookieString ?? (typeof document !== 'undefined' ? document.cookie : '');
  for (const part of source.split(';')) {
    const [k, ...rest] = part.trim().split('=');
    if (k === name) return decodeURIComponent(rest.join('='));
  }
  return null;
}

/** Web: the refresh token lives in the httpOnly cookie; we only echo the CSRF cookie as a header. */
export const transport: RefreshTransport = {
  kind: 'web',
  baseHeaders: {},
  async refreshRequest() {
    const csrf = readCookie(CSRF_COOKIE);
    if (!csrf) return null;
    return { headers: { 'X-CSRF-Token': csrf }, data: {} };
  },
  async persist() {
    // cookie is rotated by the server
  },
  async clear() {
    // the server clears both cookies on logout; nothing is stored client-side
  },
};
