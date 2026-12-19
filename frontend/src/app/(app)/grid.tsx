import { GridScreen } from '../../features/grid/GridScreen';
import { useSession } from '../../stores/session';

/** Grid: the hierarchy NLDC → RLDC → SLDC → owner → unit → site → device, live (docs/DASHBOARD_PLAN.md). */
export default function Grid() {
  const user = useSession((s) => s.user);
  if (!user) return null;
  return <GridScreen user={user} />;
}
