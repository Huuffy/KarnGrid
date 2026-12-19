import type { DemoAccount, PermissionGroup } from '../../lib/api/types';

export const GROUP_ORDER: PermissionGroup[] = ['admin', 'act', 'audit', 'field'];
export const NO_REGION = '—';

const LEVEL_RANK = { national: 0, region: 1, area: 2 } as const;

/** Group the picker cards by permission group, national first, then region, then state. */
export function groupAccounts(
  accounts: DemoAccount[],
  filter: { region: string | null; query: string },
): { group: PermissionGroup; accounts: DemoAccount[] }[] {
  const q = filter.query.trim().toLowerCase();
  const match = (a: DemoAccount) => {
    if (filter.region) {
      // national accounts stay visible under every region filter
      if (a.scope_level !== 'national') {
        const r = a.region ?? NO_REGION;
        if (r !== filter.region) return false;
      }
    }
    if (!q) return true;
    return [a.username, a.display_name, a.scope_code, a.region ?? ''].some((v) => v.toLowerCase().includes(q));
  };
  return GROUP_ORDER.map((group) => ({
    group,
    accounts: accounts
      .filter((a) => a.group === group && match(a))
      .sort(
        (a, b) =>
          LEVEL_RANK[a.scope_level] - LEVEL_RANK[b.scope_level] ||
          (a.region ?? 'ZZ').localeCompare(b.region ?? 'ZZ') ||
          a.display_name.localeCompare(b.display_name),
      ),
  })).filter((g) => g.accounts.length > 0);
}

/** Region filter chips, from the data (never a hard-coded list). */
export function regionsOf(accounts: DemoAccount[]): string[] {
  const set = new Set<string>();
  for (const a of accounts) if (a.scope_level !== 'national') set.add(a.region ?? NO_REGION);
  return [...set].sort((a, b) => (a === NO_REGION ? 1 : b === NO_REGION ? -1 : a.localeCompare(b)));
}

/** The base32 secret from an otpauth:// URI, for the demo card. */
export function totpSecret(uri: string | null): string | null {
  if (!uri) return null;
  const m = /[?&]secret=([A-Z2-7]+)/i.exec(uri);
  return m ? m[1] : null;
}

/**
 * Demo only: the current TOTP code for a demo secret, computed in the browser (RFC 6238, HMAC-SHA1, 30 s, 6 digits)
 * so a presenter without an authenticator app can sign in as an MFA account. The demo endpoint (and so this panel)
 * does not exist when the demo flag is off; production never shows secrets.
 */
function base32Decode(s: string): Uint8Array {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = s.replace(/=+$/, '').toUpperCase();
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = A.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export async function demoTotp(secret: string, now: number = Date.now()): Promise<{ code: string; secondsLeft: number } | null> {
  const subtle = (globalThis.crypto as Crypto | undefined)?.subtle;
  if (!subtle) return null;
  const step = Math.floor(now / 1000 / 30);
  const msg = new ArrayBuffer(8);
  new DataView(msg).setUint32(4, step);
  const key = await subtle.importKey('raw', base32Decode(secret).slice().buffer as ArrayBuffer, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const h = new Uint8Array(await subtle.sign('HMAC', key, msg));
  const o = h[h.length - 1] & 0x0f;
  const bin = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return { code: String(bin % 1_000_000).padStart(6, '0'), secondsLeft: 30 - (Math.floor(now / 1000) % 30) };
}
