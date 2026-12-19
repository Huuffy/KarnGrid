import { Redirect, Slot } from 'expo-router';

import { homeFor } from '../../lib/auth/roles';
import { useSession } from '../../stores/session';

export default function AuthLayout() {
  const { status, user } = useSession();
  if (status === 'signedIn' && user) return <Redirect href={homeFor(user)} />;
  return <Slot />;
}
