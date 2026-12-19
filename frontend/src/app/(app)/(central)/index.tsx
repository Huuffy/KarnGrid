import { CommandScreen } from '../../../features/command/CommandScreen';
import { useSession } from '../../../stores/session';

/** Command: what needs a decision now. */
export default function Command() {
  const user = useSession((s) => s.user);
  if (!user) return null;
  return <CommandScreen user={user} />;
}
