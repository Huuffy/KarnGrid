import type { User } from '../api/types';

/**
 * Role → home route. The route groups exist for navigation only; the server enforces every
 * scope. Until S3 (region), S4 (state), S12 (compliance) and S18 (field) are built, every role
 * lands on the wall, which the server already scopes to the user's subtree.
 */
export function homeFor(_user: User): '/' {
  return '/';
}

export function can(user: User | null, permission: string): boolean {
  return !!user?.permissions.includes(permission);
}
