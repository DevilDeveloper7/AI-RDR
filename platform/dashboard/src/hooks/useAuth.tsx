// Auth context - task F0.4. Deliberately thin: the backend has no
// refresh-token flow (a token is just valid until its 8h expiry -
// backend/auth.py's DEFAULT_TOKEN_EXPIRY_HOURS), so there's no
// background-refresh machinery to build here, unlike lumax-frontend's
// own useAuth.tsx (which refreshes httpOnly cookies on 401). A 401 from
// apiClient simply clears the stored token and bounces to /login - see
// apiClient.ts's setOnSessionExpired.
import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';

import { getStoredToken, setOnSessionExpired, setStoredToken } from '../lib/apiClient';
import { queryClient, useLogin, useMe } from '../lib/queries';
import type { Role } from '../lib/types';

interface AuthContextValue {
  isAuthenticated: boolean;
  username: string | null;
  role: Role | null;
  isLoading: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [hasToken, setHasToken] = useState(() => getStoredToken() !== null);
  const meQuery = useMe(hasToken);
  const loginMutation = useLogin();

  useEffect(() => {
    setOnSessionExpired(() => setHasToken(false));
    return () => setOnSessionExpired(null);
  }, []);

  const login = async (username: string, password: string) => {
    const result = await loginMutation.mutateAsync({ username, password });
    setStoredToken(result.token);
    setHasToken(true);
  };

  const logout = () => {
    setStoredToken(null);
    setHasToken(false);
    queryClient.clear();
  };

  // No manual useMemo here - React Compiler (vite.config.ts) handles
  // this automatically; hand-memoizing would go against this project's
  // own stated convention of letting the compiler do it.
  const value: AuthContextValue = {
    isAuthenticated: hasToken && meQuery.isSuccess,
    username: meQuery.data?.username ?? null,
    role: meQuery.data?.role ?? null,
    isLoading: hasToken && meQuery.isLoading,
    login,
    logout,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within an AuthProvider');
  return ctx;
}
