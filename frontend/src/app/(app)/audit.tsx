import { AuditScreen } from '../../features/audit/AuditScreen';
import { useSession } from '../../stores/session';

/** Audit trail: who did what, when, to which object; the full history of any alert, incident or isolation. */
export default function Audit() {
  const user = useSession((s) => s.user);
  if (!user) return null;
  return <AuditScreen user={user} />;
}
