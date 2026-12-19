import { create } from 'zustand';

import en from './en.json';
import hi from './hi.json';

export type Locale = 'en' | 'hi';

const dictionaries: Record<Locale, unknown> = { en, hi };

type LocaleState = { locale: Locale; setLocale: (l: Locale) => void; toggle: () => void };

export const useLocaleStore = create<LocaleState>((set, get) => ({
  locale: 'en',
  setLocale: (locale) => set({ locale }),
  toggle: () => set({ locale: get().locale === 'en' ? 'hi' : 'en' }),
}));

function lookup(dict: unknown, key: string): string | undefined {
  let node: unknown = dict;
  for (const part of key.split('.')) {
    if (node && typeof node === 'object' && part in (node as Record<string, unknown>)) {
      node = (node as Record<string, unknown>)[part];
    } else {
      return undefined;
    }
  }
  return typeof node === 'string' ? node : undefined;
}

export type Vars = Record<string, string | number>;

/** Translate `key` for `locale`, falling back to English, then to the key itself. */
export function translate(locale: Locale, key: string, vars?: Vars): string {
  const raw = lookup(dictionaries[locale], key) ?? lookup(dictionaries.en, key) ?? key;
  if (!vars) return raw;
  return raw.replace(/\{(\w+)\}/g, (m, name: string) =>
    name in vars ? String(vars[name]) : m,
  );
}

export function useT() {
  const locale = useLocaleStore((s) => s.locale);
  return (key: string, vars?: Vars) => translate(locale, key, vars);
}
