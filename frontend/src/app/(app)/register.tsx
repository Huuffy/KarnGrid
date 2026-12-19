import { Tabs } from '../../components/ui/Tabs';
import { RegisterScreen } from '../../features/register/RegisterScreen';
import { RiskScreen } from '../../features/risk/RiskScreen';

/** Assets and exposure: every device, and the risk ranking of what to fix first. */
export default function Assets() {
  return (
    <Tabs testID="assets" tabs={[
      { label: 'Asset register', render: () => <RegisterScreen /> },
      { label: 'What to fix first', render: () => <RiskScreen /> },
    ]} />
  );
}
