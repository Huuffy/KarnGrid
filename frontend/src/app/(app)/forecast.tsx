import { ScrollView } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { Tabs } from '../../components/ui/Tabs';
import { ForecastScreen } from '../../features/forecast/ForecastScreen';
import { MemoryPanel } from '../../features/wall/MemoryPanel';
import { PulsePanel } from '../../features/wall/PulsePanel';

function Frequency() {
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content}>
      <PulsePanel />
      <MemoryPanel />
    </ScrollView>
  );
}

/** Grid operations: frequency now and its 4-year memory, the 48 h forecast and diversion. */
export default function GridOps() {
  return (
    <Tabs testID="gridops" tabs={[
      { label: 'Frequency', render: () => <Frequency /> },
      { label: 'Forecast and diversion', render: () => <ForecastScreen /> },
    ]} />
  );
}

const styles = StyleSheet.create((theme) => ({
  screen: { flex: 1, backgroundColor: theme.colors.ink },
  content: { padding: { xs: 16, xl: 28 }, gap: 24 },
}));
