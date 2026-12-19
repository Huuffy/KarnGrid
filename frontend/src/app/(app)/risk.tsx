import { Redirect } from 'expo-router';

/** Merged into a new screen; old links keep working. */
export default function Moved() {
  return <Redirect href="/register" />;
}
