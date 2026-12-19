import { PathsScreen } from '../../features/paths/PathsScreen';
import { useSession } from '../../stores/session';

/** Attack paths and blast radius (S9). */
export default function Paths() {
  const user = useSession((s) => s.user);
  if (!user) return null;
  return <PathsScreen user={user} />;
}
