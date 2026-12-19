import {
  Camera,
  GeoJSONSource,
  Layer,
  Map,
  type LngLatBounds,
} from '@maplibre/maplibre-react-native';
import { useEffect, useMemo, useState } from 'react';
import { View } from 'react-native';
import { useUnistyles } from 'react-native-unistyles';
import { Asset } from 'expo-asset';

import type { SubstationProps } from '../../lib/api/types';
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
  regionLineLayer,
  stateFillLayer,
  stateLineLayer,
  substationCircleLayer,
} from './layers';

async function loadGeo(mod: number): Promise<BoundaryCollection> {
  const asset = Asset.fromModule(mod);
  await asset.downloadAsync();
  const res = await fetch(asset.localUri ?? asset.uri);
  return (await res.json()) as BoundaryCollection;
}

/**
 * Native renderer (MLRN v11, dev build only). Same props and shared layer specs as the web map.
 * Basemap admin borders cannot be filtered per layer here before load, so on native the bundled
 * SoI outline is always drawn on top and the basemap falls back to the plain style on failure.
 */
export default function GridMap({
  themeName,
  substations,
  scope,
  onSelectSubstation,
  onBasemapStatus,
  testID,
}: GridMapProps) {
  const { theme } = useUnistyles();
  const [states, setStates] = useState<BoundaryCollection | null>(null);
  const [regions, setRegions] = useState<BoundaryCollection | null>(null);
  const [offline, setOffline] = useState(false);
  const scopeKey = `${scope.level}:${scope.code}`;
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const scopeStates = useMemo(() => scopeStateCodes(states, scope), [states, scopeKey]);

  useEffect(() => {
    let alive = true;
    Promise.all([loadGeo(STATES_ASSET), loadGeo(REGIONS_ASSET)])
      .then(([s, r]) => {
        if (alive) {
          setStates(s);
          setRegions(r);
        }
      })
      .catch((err: unknown) => console.warn('[GridMap] boundary load failed', err));
    return () => {
      alive = false;
    };
  }, []);

  const bounds: LngLatBounds = useMemo(
    () => (states && boundsOf(states, scopeStates)) ?? INDIA_BOUNDS,
    [states, scopeStates],
  );

  return (
    <View testID={testID} style={{ flex: 1, minHeight: 280 }}>
      <Map
        style={{ flex: 1 }}
        mapStyle={offline ? fallbackStyle(theme.colors.ink) : BASEMAP_URL[themeName]}
        attribution
        logo={false}
        compass={false}
        touchRotate={false}
        onDidFinishLoadingMap={() => onBasemapStatus?.('tiles')}
        onDidFailLoadingMap={() => {
          setOffline(true);
          onBasemapStatus?.('offline');
        }}
      >
        <Camera initialViewState={{ bounds, padding: { top: 24, right: 24, bottom: 24, left: 24 } }} />
        {states ? (
          <GeoJSONSource id={SRC.states} data={states as unknown as GeoJSON.FeatureCollection}>
            <Layer {...stateFillLayer(theme.colors.stateFill, scopeStates)} />
            <Layer {...stateLineLayer(theme.colors.stateLine)} />
          </GeoJSONSource>
        ) : null}
        {regions ? (
          <GeoJSONSource id={SRC.regions} data={regions as unknown as GeoJSON.FeatureCollection}>
            <Layer {...regionLineLayer(theme.colors.text)} />
          </GeoJSONSource>
        ) : null}
        {substations ? (
          <GeoJSONSource
            id={SRC.substations}
            data={substations as unknown as GeoJSON.FeatureCollection}
            onPress={(e) => {
              const f = e.nativeEvent.features?.[0];
              onSelectSubstation?.((f?.properties as SubstationProps | undefined) ?? null);
            }}
          >
            <Layer {...substationCircleLayer(theme.colors.ink)} />
          </GeoJSONSource>
        ) : null}
      </Map>
    </View>
  );
}
