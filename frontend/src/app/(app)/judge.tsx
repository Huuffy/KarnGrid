import { Tabs } from '../../components/ui/Tabs';
import { JudgeScreen } from '../../features/judge/JudgeScreen';
import { ModelsScreen } from '../../features/models/ModelsScreen';

/** Assurance: can we trust detection? Red/Blue/Judge rounds and model gates. */
export default function Assurance() {
  return (
    <Tabs testID="assurance" tabs={[
      { label: 'Red / Blue / Judge', render: () => <JudgeScreen /> },
      { label: 'Detection models', render: () => <ModelsScreen /> },
    ]} />
  );
}
