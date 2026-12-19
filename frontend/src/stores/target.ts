import { create } from 'zustand';

/** Target domains (config/domains.yaml). 'all' is the default focus; every screen filters by this. */
export type Target = 'all' | 'grid' | 'its' | 'water' | 'ami' | 'muni';

/** `plain` is the everyday name shown on buttons; `label` the formal name; `short` for tight spaces (tables, legends);
 * `about` one line for people outside the field. */
export const TARGETS: { key: Target; label: string; short: string; plain: string; about: string; hue: string }[] = [
  { key: 'all', label: 'All targets', short: 'All', plain: 'Everything', about: 'All four city systems and the power grid together.', hue: '#D4AF37' },
  { key: 'its', label: 'Intelligent Traffic Systems', short: 'ITS', plain: 'Traffic systems (ITS)',
    about: 'Traffic-signal controllers, traffic and speed cameras, bus and metro control systems.', hue: '#3CC7B4' },
  { key: 'water', label: 'SCADA water distribution', short: 'Water', plain: 'Water supply',
    about: 'Computers that run pumps, valves, water tanks and treatment plants (SCADA: remote control of machines).', hue: '#45B3F0' },
  { key: 'ami', label: 'Smart Grid AMI', short: 'AMI', plain: 'Smart meters (AMI)',
    about: 'Smart electricity meters and the server that reads them and can switch supply on or off remotely.', hue: '#E7C46A' },
  { key: 'muni', label: 'Municipal cloud portals', short: 'Municipal', plain: 'City portals',
    about: 'City websites and apps: property tax, water bills, certificates, complaints, and the cloud servers behind them.', hue: '#C08AF2' },
  { key: 'grid', label: 'Power grid (platform)', short: 'Grid', plain: 'Power grid',
    about: 'Power stations, high-voltage lines and substations underneath: the other four depend on it.', hue: '#7FA2FF' },
];

export const targetInfo = (t: Target) => TARGETS.find((x) => x.key === t) ?? TARGETS[0];

const KEY = 'karna.target';
const VALID = new Set(TARGETS.map((x) => x.key));

/** Per-viewer convenience: remember the focus across reloads (web only; storage may be blocked, so guarded). */
function load(): Target {
  try {
    const v = typeof localStorage !== 'undefined' ? localStorage.getItem(KEY) : null;
    return v && VALID.has(v as Target) ? (v as Target) : 'all';
  } catch {
    return 'all';
  }
}

export const useTarget = create<{ target: Target; setTarget: (t: Target) => void }>((set) => ({
  target: load(),
  setTarget: (target) => {
    try {
      if (typeof localStorage !== 'undefined') localStorage.setItem(KEY, target);
    } catch {
      /* storage unavailable: focus still works for this page */
    }
    set({ target });
  },
}));

/** API param: undefined for 'all'. */
export const domainParam = (t: Target) => (t === 'all' ? undefined : t);
