module.exports = function (api) {
  api.cache(true);
  return {
    presets: ['babel-preset-expo'],
    plugins: [
      // Unistyles must run before other plugins; it processes everything under src/.
      ['react-native-unistyles/plugin', { root: 'src' }],
    ],
  };
};
