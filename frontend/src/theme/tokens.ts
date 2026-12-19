/**
 * Karñ design tokens: black and gold. Gold is brand, selection and emphasis only, never status.
 * Status (RAG) keeps red / orange / green with a glyph and a label. Target hues appear only on the map and legends.
 * Region fills are quiet warm greys so the map shows activity, not geography.
 */

export const rag = {
  ok: '#3DBE7A',
  warn: '#F28C28',
  crit: '#E5484D',
  /** not evaluated: no rollup yet (shown with a label, never colour alone) */
  none: '#6B675E',
} as const;

export const sector = {
  power: '#7FA2FF',
  water: '#45B3F0',
  health: '#D97AAE',
  telecom: '#C08AF2',
  transport: '#3CC7B4',
  cloud: '#8C877C',
} as const;

/** RLDC region hues for the map fill. Data-driven lookups use the region code from the API. */
export const regionHue: Record<string, string> = {
  NR: '#2A2822',
  WR: '#24221D',
  SR: '#2E2B24',
  ER: '#26241E',
  NER: '#302D25',
};
export const regionHueFallback = '#22201B';

/** gold: brand, selection, emphasis and the CERT-In clock rail. Never a status colour. */
export const gold = { base: '#D4AF37', deep: '#8C7426', faint: '#3A3218', text: '#E9CF7A' } as const;

export const memory = ['#2A2414', '#5C4D1E', '#B39432'] as const;

/** Who filled a CERT-In form field (always shown with a label too): Karñ data, needs the officer, typed by a person, demo default. */
export const formFill = { karna: rag.ok, needs_input: rag.warn, entered: '#C08AF2', demo: '#45B3F0' } as const;

const shared = {
  rag,
  formFill,
  sector,
  memory,
  gold,
  focus: '#D4AF37',
  radius: { panel: 2, tile: 2, strip: 0 },
  space: (n: number) => n * 8,
  font: {
    sans: 'IBMPlexSans_400Regular',
    sansMedium: 'IBMPlexSans_500Medium',
    sansSemi: 'IBMPlexSans_600SemiBold',
    deva: 'IBMPlexSansDevanagari_400Regular',
    devaSemi: 'IBMPlexSansDevanagari_600SemiBold',
    mono: 'IBMPlexMono_400Regular',
  },
  /** wall / desktop / phone scale, picked by breakpoint in components */
  type: {
    kpi: { xxl: 44, xl: 32, xs: 28 },
    title: { xxl: 17, xl: 17, xs: 15 },
    body: { xxl: 15, xl: 14, xs: 15 },
    meta: 12,
  },
} as const;

export const darkTheme = {
  ...shared,
  name: 'dark' as const,
  colors: {
    ink: '#000000',
    panel: '#0D0C0A',
    well: '#16140F',
    rule: '#2B271E',
    text: '#F3EEE2',
    textDim: '#9C9483',
    textOnBar: '#000000',
    stateFill: 0.55,
    stateLine: '#5C5446',
  },
};

export const lightTheme = {
  ...shared,
  name: 'light' as const,
  colors: {
    ink: '#FAF8F2',
    panel: '#FFFFFF',
    well: '#F2EEE3',
    rule: '#E2DBC8',
    text: '#14120D',
    textDim: '#6B6352',
    textOnBar: '#000000',
    stateFill: 0.2,
    stateLine: '#8C8270',
  },
};

export type KarnaTheme = typeof darkTheme;

export const breakpoints = {
  xs: 0,
  md: 768,
  xl: 1280,
  xxl: 1920,
} as const;

export type Rag = 'green' | 'amber' | 'red' | 'grey';

export function ragColor(r: Rag | string | undefined): string {
  switch (r) {
    case 'green':
      return rag.ok;
    case 'amber':
      return rag.warn;
    case 'red':
      return rag.crit;
    default:
      return rag.none;
  }
}

/** RAG never travels on colour alone: a glyph and a label go with it. */
export function ragGlyph(r: Rag | string | undefined): string {
  switch (r) {
    case 'green':
      return '●';
    case 'amber':
      return '▲';
    case 'red':
      return '◆';
    default:
      return '○';
  }
}
