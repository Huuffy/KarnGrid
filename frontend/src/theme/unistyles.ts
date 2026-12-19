import { StyleSheet } from 'react-native-unistyles';

import { breakpoints, darkTheme, lightTheme } from './tokens';

const appThemes = { dark: darkTheme, light: lightTheme };

type AppThemes = typeof appThemes;
type AppBreakpoints = typeof breakpoints;

declare module 'react-native-unistyles' {
  export interface UnistylesThemes extends AppThemes {}
  export interface UnistylesBreakpoints extends AppBreakpoints {}
}

StyleSheet.configure({
  themes: appThemes,
  breakpoints,
  // The wall is dark by default; the toggle switches to the daylight theme.
  settings: { initialTheme: 'dark' },
});
