import 'maplibre-gl/dist/maplibre-gl.css';

import { MapboxOverlay, type MapboxOverlayProps } from '@deck.gl/mapbox';
import { LineLayer, ScatterplotLayer } from '@deck.gl/layers';
import { Asset } from 'expo-asset';
import maplibregl, { type IControl, type Map as MaplibreMap, type StyleSpecification } from 'maplibre-gl';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Map, {
  AttributionControl,
  Layer,
  NavigationControl,
  Source,
  useControl,
  type MapRef,
} from 'react-map-gl/maplibre';
import { View } from 'react-native';
import { useUnistyles } from 'react-native-unistyles';

import type { SubstationProps } from '../../lib/api/types';
import { ragColor } from '../../theme/tokens';
import {
  boundsOf,
  scopeStateCodes,
  REGIONS_ASSET,
  STATES_ASSET,
  type BoundaryCollection,
  type GridMapProps,
} from './GridMap.types';
import {
  BASEMAP_URL,
  INDIA_BOUNDS,
  SRC,
  fallbackStyle,
  isBasemapPoliticalLayer,
  regionLineLayer,
  stateFillLayer,
  stateLineLayer,
  substationRadiusPx,
} from './layers';

const TILE_TIMEOUT_MS = 8000;

async function loadGeo(mod: number): Promise<BoundaryCollection> {
  const asset = Asset.fromModule(mod);
  const res = await fetch(asset.uri);
  if (!res.ok) throw new Error(`boundary asset ${res.status}`);
  return (await res.json()) as BoundaryCollection;
}

function DeckOverlay(props: MapboxOverlayProps) {
  // MapboxOverlay implements the IControl shape maplibre expects.
  const overlay = useControl(() => new MapboxOverlay(props) as unknown as IControl) as unknown as MapboxOverlay;
  overlay.setProps(props);
  return null;
}

function hexToRgb(hex: string, alpha = 255): [number, number, number, number] {
  const n = parseInt(hex.slice(1), 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255, alpha];
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

export default function GridMap({
  themeName,
  substations,
  domainSites,
  activity,
  showSubstations = true,
  lines,
  points,
  onSelectPoint,
  stateFill,
  onSelectState,
  fitBounds,
  scope,
  onSelectSubstation,
  onBasemapStatus,
  testID,
}: GridMapProps) {
  const { theme } = useUnistyles();
  const mapRef = useRef<MapRef>(null);
  const [states, setStates] = useState<BoundaryCollection | null>(null);
  const [regions, setRegions] = useState<BoundaryCollection | null>(null);
  const [offline, setOffline] = useState(false);
  const scopeKey = `${scope.level}:${scope.code}`;
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const scopeStates = useMemo(() => scopeStateCodes(states, scope), [states, scopeKey]);
  const loaded = useRef(false);
  // Our sources are added only once the basemap style has loaded, or maplibre drops them.
  const [styleReady, setStyleReady] = useState(false);
  const blankImages = useRef(new WeakSet<MaplibreMap>());
  const pickedAt = useRef(0);   // a deck point was clicked: the map's own click (state fill) must not also fire

  useEffect(() => {
    let alive = true;
    Promise.all([loadGeo(STATES_ASSET), loadGeo(REGIONS_ASSET)])
      .then(([s, r]) => {
        if (!alive) return;
        setStates(s);
        setRegions(r);
      })
      .catch((err: unknown) => console.warn('[GridMap] boundary load failed', err));
    return () => {
      alive = false;
    };
  }, []);

  // Offline fallback: if the basemap has not loaded in time, draw only the bundled outline.
  useEffect(() => {
    loaded.current = false;
    if (offline) return;
    const t = setTimeout(() => {
      if (!loaded.current) setOffline(true);
    }, TILE_TIMEOUT_MS);
    return () => clearTimeout(t);
  }, [themeName, offline]);

  useEffect(() => {
    onBasemapStatus?.(offline ? 'offline' : 'tiles');
  }, [offline, onBasemapStatus]);

  const mapStyle = useMemo<string | StyleSpecification>(
    () => (offline ? (fallbackStyle(theme.colors.ink) as StyleSpecification) : BASEMAP_URL[themeName]),
    [offline, themeName, theme.colors.ink],
  );

  const hideBasemapBorders = useCallback((map: MaplibreMap) => {
    const style = map.getStyle();
    for (const layer of style?.layers ?? []) {
      if (isBasemapPoliticalLayer(layer as { id: string; 'source-layer'?: string })) {
        map.setLayoutProperty(layer.id, 'visibility', 'none');
      }
    }
  }, []);

  const fit = useCallback(() => {
    const map = mapRef.current;
    if (!map) return;
    const b = fitBounds ?? (states && boundsOf(states, scopeStates)) ?? INDIA_BOUNDS;
    map.fitBounds(
      [
        [b[0], b[1]],
        [b[2], b[3]],
      ],
      { padding: 24, duration: 0, maxZoom: 13 },
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [states, scopeStates, fitBounds?.join(',')]);

  useEffect(() => {
    if (styleReady) fit();
  }, [fit, styleReady]);

  const layers = useMemo(() => {
    const dim = (activity?.length ?? 0) > 0;   // activity present: context fades so the live picture stands out
    const site = (domainSites ?? []).map(
      (g) =>
        new ScatterplotLayer<(typeof g.features)[number]>({
          id: 'sites-' + g.domain,
          data: g.features,
          getPosition: (f) => f.geometry.coordinates as [number, number],
          getRadius: 2.5,
          radiusUnits: 'pixels',
          radiusMinPixels: 1.5,
          getFillColor: hexToRgb(g.color, dim ? 55 : 210),
          stroked: false,
          pickable: true,
        }),
    );
    const act = activity?.length
      ? [
          new ScatterplotLayer<NonNullable<typeof activity>[number]>({
            id: 'activity-halo',
            data: activity,
            getPosition: (a) => [a.lon, a.lat],
            getRadius: 9,
            radiusUnits: 'pixels',
            getFillColor: (a) => hexToRgb(a.color, 60),
            stroked: false,
          }),
          new ScatterplotLayer<NonNullable<typeof activity>[number]>({
            id: 'activity',
            data: activity,
            getPosition: (a) => [a.lon, a.lat],
            getRadius: (a) => (a.kind === 'attack' ? 4.5 : 3.5),
            radiusUnits: 'pixels',
            getFillColor: (a) => hexToRgb(a.color, 255),
            getLineColor: hexToRgb(theme.colors.ink, 255),
            lineWidthMinPixels: 1,
            stroked: true,
            pickable: true,
          }),
        ]
      : [];
    // Connection lines go under every point layer. Coordinates are a flat [x1, y1, x2, y2, ...] array.
    const lineLayers = (lines ?? []).filter((l) => l.coords.length >= 4).map((l) => {
      const c = l.coords;
      return new LineLayer<number>({
        id: 'lines-' + l.key,
        data: Array.from({ length: Math.floor(c.length / 4) }, (_, i) => i),
        getSourcePosition: (i) => [c[4 * i], c[4 * i + 1]],
        getTargetPosition: (i) => [c[4 * i + 2], c[4 * i + 3]],
        getColor: hexToRgb(l.color, l.alpha ?? 90),
        getWidth: l.width ?? 1,
        widthUnits: 'pixels',
        widthMinPixels: 0.5,
      });
    });
    const pointLayers = (points ?? []).map(
      (g) =>
        new ScatterplotLayer<(typeof g.data)[number]>({
          id: 'points-' + g.key,
          data: g.data,
          getPosition: (a) => [a.lon, a.lat],
          getRadius: g.radius ?? 4,
          radiusUnits: 'pixels',
          filled: !g.ring,
          getFillColor: hexToRgb(g.color, 235),
          getLineColor: g.ring ? hexToRgb(g.color, 255) : hexToRgb(theme.colors.ink, 255),
          lineWidthMinPixels: g.ring ? 2 : 1,
          stroked: true,
          pickable: true,
          onClick: (info) => {
            if (!info.object || !onSelectPoint) return false;
            pickedAt.current = Date.now();
            onSelectPoint(g.key, info.object);
            return true;
          },
          updateTriggers: { getRadius: g.radius, getFillColor: g.color },
        }),
    );
    if (!substations || !showSubstations) return [...lineLayers, ...site, ...act, ...pointLayers];
    return [
      ...lineLayers,
      ...site,
      new ScatterplotLayer<(typeof substations.features)[number]>({
        id: 'substations',
        data: substations.features,
        getPosition: (f) => f.geometry.coordinates,
        getRadius: (f) => substationRadiusPx(f.properties.voltage_band),
        radiusUnits: 'pixels',
        radiusMinPixels: 1.5,
        // RAG is not evaluated yet: the not-evaluated tone, never green.
        getFillColor: hexToRgb(ragColor('grey'), dim ? 70 : 200),
        getLineColor: hexToRgb(theme.colors.ink, 220),
        lineWidthMinPixels: 0.5,
        stroked: true,
        pickable: true,
        onClick: (info) => {
          onSelectSubstation?.(info.object ? info.object.properties : null);
          return true;
        },
      }),
      ...act,
      ...pointLayers,
    ];
  }, [substations, theme.colors.ink, onSelectSubstation, onSelectPoint, domainSites, showSubstations, activity, lines, points]);

  const getTooltip = useCallback(
    ({ object }: { object?: { properties: SubstationProps } | null }) => {
      if (!object) return null;
      const act = object as unknown as { label?: string; device_id?: string; kind?: string };
      if (act.label && act.device_id) {
        return {
          html: '<div style="font:500 13px IBM Plex Sans,sans-serif">' + escapeHtml(act.label) + '</div><div style="font:12px IBM Plex Mono,monospace;opacity:.8">' + escapeHtml(act.device_id) + '</div>',
          style: { background: theme.colors.panel, color: theme.colors.text, padding: '6px 8px', borderRadius: '2px', border: '1px solid ' + theme.colors.rule },
        };
      }
      const p = object.properties;
      const site = p as unknown as { kind?: string; name?: string | null; display_name?: string | null; sldc_code?: string | null };
      if (site.kind) {
        const title = escapeHtml(site.display_name ?? site.name ?? site.kind.replace(/_/g, ' '));
        const meta = escapeHtml([site.kind.replace(/_/g, ' '), site.sldc_code, 'OpenStreetMap'].filter(Boolean).join(' / '));
        return {
          html: '<div style="font:500 13px IBM Plex Sans,sans-serif">' + title + '</div><div style="font:12px IBM Plex Sans,sans-serif;opacity:.8">' + meta + '</div>',
          style: { background: theme.colors.panel, color: theme.colors.text, padding: '6px 8px', borderRadius: '3px' },
        };
      }
      const name = escapeHtml((p as { display_name?: string | null }).display_name ?? p.name ?? 'Substation');
      const kv = p.voltage_kv ? `${Math.round(p.voltage_kv)} kV` : (p.voltage_band ?? '');
      const meta = [kv, p.owner, p.sldc_code].filter(Boolean).map((v) => escapeHtml(String(v))).join(' / ');
      return {
        html: `<div style="font:500 13px IBMPlexSans_500Medium,'IBM Plex Sans',sans-serif">${name}</div><div style="font:12px IBMPlexSans_400Regular,'IBM Plex Sans',sans-serif;opacity:.8">${meta}</div>`,
        style: {
          background: theme.colors.panel,
          color: theme.colors.text,
          border: `1px solid ${theme.colors.rule}`,
          borderRadius: '3px',
          padding: '6px 8px',
        },
      };
    },
    [theme.colors.panel, theme.colors.text, theme.colors.rule],
  );

  return (
    <View testID={testID} style={{ flex: 1, minHeight: 280 }}>
      <Map
        ref={mapRef}
        // static import: react-map-gl otherwise lazy-loads maplibre-gl, which stalled under Metro dev
        mapLib={maplibregl}
        mapStyle={mapStyle}
        initialViewState={{ bounds: [[INDIA_BOUNDS[0], INDIA_BOUNDS[1]], [INDIA_BOUNDS[2], INDIA_BOUNDS[3]]] }}
        style={{ width: '100%', height: '100%' }}
        attributionControl={false}
        dragRotate={false}
        maxBounds={[55, -2, 110, 42]}
        onLoad={(e) => {
          loaded.current = true;
          setStyleReady(true);
          // test hook: lets the e2e suite inspect the map
          (globalThis as { __karnaMap?: MaplibreMap }).__karnaMap = e.target;
          hideBasemapBorders(e.target);
          fit();
        }}
        onStyleData={(e) => {
          const map = e.target;
          // OpenFreeMap sprites miss some icons; register a 1x1 blank so the console stays clean.
          if (!blankImages.current.has(map)) {
            blankImages.current.add(map);
            map.on('styleimagemissing', (ev: { id: string }) => {
              if (!map.hasImage(ev.id)) map.addImage(ev.id, { width: 1, height: 1, data: new Uint8Array(4) });
            });
          }
          hideBasemapBorders(map);
          if (map.isStyleLoaded()) setStyleReady(true);
        }}
        onError={(e) => {
          // Tile/style failures before load switch to the bundled outline.
          if (!loaded.current && !offline) setOffline(true);
          void e;
        }}
        interactiveLayerIds={stateFill && onSelectState ? ['karna-state-rag'] : undefined}
        onClick={(e) => {
          const code = e.features?.find((f) => f.layer.id === 'karna-state-rag')?.properties?.state_code as string | undefined;
          if (code && onSelectState) {
            // let a deck point click (handled on the same event) win over the state underneath it
            setTimeout(() => { if (Date.now() - pickedAt.current > 250) onSelectState(code); }, 0);
            return;
          }
          if (!e.features?.length) onSelectSubstation?.(null);
        }}
        cursor={stateFill && onSelectState ? 'pointer' : undefined}
      >
        <AttributionControl compact position="bottom-right" />
        <NavigationControl position="top-right" showCompass={false} />
        {styleReady && states ? (
          <Source id={SRC.states} type="geojson" data={states as unknown as GeoJSON.FeatureCollection}>
            <Layer {...stateFillLayer(theme.colors.stateFill, scopeStates)} />
            {stateFill && Object.keys(stateFill).length ? (
              <Layer
                id="karna-state-rag"
                type="fill"
                source={SRC.states}
                paint={{
                  'fill-color': ['match', ['get', 'state_code'], ...Object.entries(stateFill).flat(), 'rgba(0,0,0,0)'] as never,
                  'fill-opacity': 1,
                }}
              />
            ) : null}
            <Layer {...stateLineLayer(theme.colors.stateLine)} />
          </Source>
        ) : null}
        {styleReady && regions ? (
          <Source id={SRC.regions} type="geojson" data={regions as unknown as GeoJSON.FeatureCollection}>
            <Layer {...regionLineLayer(theme.colors.text)} />
          </Source>
        ) : null}
        <DeckOverlay layers={layers} interleaved={false} getTooltip={getTooltip as MapboxOverlayProps['getTooltip']} />
      </Map>
    </View>
  );
}
