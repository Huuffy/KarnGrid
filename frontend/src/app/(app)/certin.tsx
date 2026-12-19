import { Tabs } from '../../components/ui/Tabs';
import { ReportsView, StandardsView } from '../../features/certin/CertinScreen';

/** CERT-In: fill and generate the incident reports, and see the rules we report under. */
export default function Certin() {
  return (
    <Tabs testID="certin" tabs={[
      { label: 'Reports', render: () => <ReportsView /> },
      { label: 'Rules we report under', render: () => <StandardsView /> },
    ]} />
  );
}
