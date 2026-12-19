import { create } from 'zustand';

import type { User } from '../lib/api/types';

export type SessionStatus = 'booting' | 'signedOut' | 'signedIn';

export interface SessionState {
  status: SessionStatus;
  user: User | null;
  /** memory only: never written to storage */
  accessToken: string | null;
  setSession: (user: User, accessToken: string) => void;
  setAccessToken: (token: string) => void;
  setUser: (user: User) => void;
  signOut: () => void;
}

export const createSessionStore = () =>
  create<SessionState>((set) => ({
    status: 'booting',
    user: null,
    accessToken: null,
    setSession: (user, accessToken) => set({ user, accessToken, status: 'signedIn' }),
    setAccessToken: (accessToken) => set({ accessToken }),
    setUser: (user) => set({ user, status: 'signedIn' }),
    signOut: () => set({ user: null, accessToken: null, status: 'signedOut' }),
  }));

export type SessionStore = ReturnType<typeof createSessionStore>;

export const useSession = createSessionStore();
