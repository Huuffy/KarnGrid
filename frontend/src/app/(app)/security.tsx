import { SecurityScreen } from '../../features/security/SecurityScreen';
import { useSession } from '../../stores/session';

/** Security and audit (S16 / S17). */
export default function Security() {
  const user = useSession((s) => s.user);
  if (!user) return null;
  return <SecurityScreen user={user} />;
}
