const { getDefaultConfig } = require('expo/metro-config');

const config = getDefaultConfig(__dirname);

// GeoJSON boundary files are bundled as assets (fetched at runtime from the same origin).
config.resolver.assetExts.push('geojson');

// zrender (ECharts) ships tslib 2.3 whose ESM wrapper breaks under Metro's interop
// ("Cannot destructure '__extends' of tslib.default"). Resolve tslib to its plain ES build.
const upstream = config.resolver.resolveRequest;
config.resolver.resolveRequest = (context, moduleName, platform) => {
  const resolve = upstream ?? context.resolveRequest;
  if (moduleName === 'tslib') return resolve(context, 'tslib/tslib.es6.js', platform);
  return resolve(context, moduleName, platform);
};

module.exports = config;
