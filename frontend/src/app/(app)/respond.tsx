import { Tabs } from '../../components/ui/Tabs';
import { Triage } from '../../features/alerts/Triage';
import { CyberCentre } from '../../features/cyber/CyberCentre';
import { CampaignQueue } from '../../features/respond/CampaignQueue';

/** Respond: one place to work attacks and failures (replaces Cyber alerts and Alert triage). */
export default function Respond() {
  return (
    <Tabs testID="respond" tabs={[
      { label: 'Grouped queue', render: () => <CampaignQueue /> },
      { label: 'Cyber alerts and stories', render: () => <CyberCentre /> },
      { label: 'Grid and device alerts', render: () => <Triage /> },
    ]} />
  );
}
