import type { ReactNode } from 'react';
import { Navigate } from 'react-router-dom';

import { useAuth } from '../hooks/useAuth';
import type { Role } from '../lib/types';

export function ProtectedRoute({
  children,
  requiredRole,
}: {
  children: ReactNode;
  // System Control Panel (task-breakdown.md S5.7) - administrator-only
  // page. Backend already 403s a non-administrator against every
  // /api/admin/* route (app.py's @require_auth(roles={"administrator"})
  // - this is the frontend-side guard on top of it, not instead of it.
  requiredRole?: Role;
}) {
  const { isAuthenticated, isLoading, role } = useAuth();

  if (isLoading) {
    return <div className="flex h-screen items-center justify-center text-sm text-gray-500">Loading…</div>;
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }

  // Authenticated but wrong role - redirect to the dashboard home, not
  // /login (they're genuinely logged in, just not allowed on this one
  // page).
  if (requiredRole && role !== requiredRole) {
    return <Navigate to="/" replace />;
  }

  return <>{children}</>;
}
