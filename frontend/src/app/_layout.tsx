import { IBMPlexMono_400Regular } from '@expo-google-fonts/ibm-plex-mono';
import {
  IBMPlexSans_400Regular,
  IBMPlexSans_500Medium,
  IBMPlexSans_600SemiBold,
} from '@expo-google-fonts/ibm-plex-sans';
import {
  IBMPlexSansDevanagari_400Regular,
  IBMPlexSansDevanagari_600SemiBold,
} from '@expo-google-fonts/ibm-plex-sans-devanagari';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useFonts } from 'expo-font';
import { Slot } from 'expo-router';
import { StatusBar } from 'expo-status-bar';
import { useEffect, useState } from 'react';
import { View } from 'react-native';
import { StyleSheet, useUnistyles } from 'react-native-unistyles';

import { auth } from '../lib/api/client';

// The session cookies belong to the API's host name (localhost). Opened as 127.0.0.1, the page can't see them, so
// every reload would land on sign-in: move to the same address under the host name the API uses.
if (typeof window !== 'undefined' && window.location?.hostname === '127.0.0.1') {
  window.location.replace(window.location.href.replace('//127.0.0.1', '//localhost'));
}

export default function RootLayout() {
  const { rt } = useUnistyles();
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: { retry: 1, refetchOnWindowFocus: true, staleTime: 15_000 },
        },
      }),
  );
  const [fontsLoaded] = useFonts({
    IBMPlexSans_400Regular,
    IBMPlexSans_500Medium,
    IBMPlexSans_600SemiBold,
    IBMPlexSansDevanagari_400Regular,
    IBMPlexSansDevanagari_600SemiBold,
    IBMPlexMono_400Regular,
  });

  // Restore a session from the refresh credential (web cookie / native SecureStore).
  useEffect(() => {
    void auth.bootstrap();
  }, []);

  return (
    <QueryClientProvider client={queryClient}>
      <StatusBar style={rt.themeName === 'light' ? 'dark' : 'light'} />
      <View style={styles.root}>{fontsLoaded ? <Slot /> : null}</View>
    </QueryClientProvider>
  );
}

const styles = StyleSheet.create((theme) => ({
  root: { flex: 1, backgroundColor: theme.colors.ink },
}));
