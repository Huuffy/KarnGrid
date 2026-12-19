/**
 * Shared MapLibre style-spec layers. The same JSON works in maplibre-gl (web) and MLRN v11
 * (native), so both renderers import from here and cannot drift apart.
 */
import type { ExpressionSpecification } from 'maplibre-gl';

import { ragColor, regionHue, regionHueFallback } from '../../theme/tokens';

export const INDIA_BOUNDS: [number, number, number, number] = [68.0, 6.5, 97.5, 37.3];
export const INDIA_CENTER: [number, number] = [82.8, 22.6];

/** OpenFreeMap vector basemaps; their admin boundary layers are hidden at load. */
export const BASEMAP_URL = {
  dark: 'https://tiles.openfreemap.org/styles/dark',
  light: 'https://tiles.openfreemap.org/styles/positron',
} as const;

/** Offline fallback: no external tiles, only the bundled SoI outline drawn on top. */
export function fallbackStyle(ink: string) {
  return {
    version: 8 as const,
    sources: {},
    layers: [{ id: 'bg', type: 'background' as const, paint: { 'background-color': ink } }],
  };
}

/**
 * Basemap layers that encode political geography (admin boundaries and state/country name
 * labels, which include disputed names). They are never shown; the SoI layer replaces them.
 */
export function isBasemapPoliticalLayer(layer: { id: string; 'source-layer'?: string }): boolean {
  return (
    layer['source-layer'] === 'boundary' ||
    /boundary|admin/i.test(layer.id) ||
    (layer['source-layer'] === 'place' && /state|country/.test(layer.id))
  );
}

function regionMatch(): ExpressionSpecification {
  const pairs = Object.entries(regionHue).flat();
  return ['match', ['coalesce', ['get', 'region'], ''], ...pairs, regionHueFallback] as unknown as ExpressionSpecification;
}

export const SRC = {
  states: 'karna-states',
  regions: 'karna-regions',
  substations: 'karna-substations',
} as const;

export function stateFillLayer(opacity: number, scopeStates: string[] | null) {
  const inScope: ExpressionSpecification | boolean = scopeStates
    ? (['in', ['get', 'state_code'], ['literal', scopeStates]] as ExpressionSpecification)
    : true;
  return {
    id: 'karna-state-fill',
    type: 'fill' as const,
    source: SRC.states,
    paint: {
      'fill-color': regionMatch(),
      'fill-opacity': ['case', inScope, opacity, opacity * 0.25] as ExpressionSpecification,
    },
  };
}

export function stateLineLayer(color: string) {
  return {
    id: 'karna-state-line',
    type: 'line' as const,
    source: SRC.states,
    paint: { 'line-color': color, 'line-width': 0.6, 'line-opacity': 0.55 },
  };
}

/** RLDC region borders: the SoI outline on top of everything else. */
export function regionLineLayer(color: string) {
  return {
    id: 'karna-region-line',
    type: 'line' as const,
    source: SRC.regions,
    paint: { 'line-color': color, 'line-width': 1.6, 'line-opacity': 0.95 },
  };
}

/** Native renderer of the substations; web draws the same encoding with deck.gl. */
export function substationCircleLayer(stroke: string) {
  return {
    id: 'karna-substations',
    type: 'circle' as const,
    source: SRC.substations,
    paint: {
      'circle-radius': substationRadiusExpr(),
      'circle-color': ragColor('grey'),
      'circle-opacity': 0.75,
      'circle-stroke-color': stroke,
      'circle-stroke-width': 0.5,
    },
  };
}

function substationRadiusExpr(): ExpressionSpecification {
  return [
    'interpolate',
    ['linear'],
    ['zoom'],
    4,
    ['match', ['get', 'voltage_band'], '765kV+', 3.5, '400kV', 2.5, 1.5],
    9,
    ['match', ['get', 'voltage_band'], '765kV+', 8, '400kV', 6, 4],
  ] as ExpressionSpecification;
}

/** Pixel radius per voltage band, used by the deck.gl layer at national zoom. */
export function substationRadiusPx(band: string | null): number {
  if (band === '765kV+') return 4;
  if (band === '400kV') return 3;
  return 1.8;
}
