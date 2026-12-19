import { MaintenanceScreen } from '../../features/maintenance/MaintenanceScreen';
import { useSession } from '../../stores/session';

/** Maintenance and tasks: Gantt by crew, open work orders, preventive plans. */
export default function Maintenance() {
  const user = useSession((s) => s.user);
  if (!user) return null;
  return <MaintenanceScreen user={user} />;
}
