// Thin fetch wrappers for every real backend/app.py route (confirmed by
// reading that file directly - task F0.2). Mirrors
// ~/Lumax-project/lumax-frontend's own apiClient.ts shape (one small
// shared client, every call goes through it - never call fetch()
// directly from a component), but diverges on auth transport: Lumax's
// backend sets httpOnly cookies and the client sends credentials:
// 'include'; this backend returns a plain JSON token with no cookie at
// all (backend/auth.py - JWT, stateless), so the token lives in
// localStorage and is attached as an Authorization header instead. No
// snake_case<->camelCase conversion either - this backend's wire shape
// IS the TS shape (see types.ts's own note).

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? 'http://localhost:5000';
const TOKEN_STORAGE_KEY = 'airdr_dashboard_token';

export function getStoredToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    // Private-window/blocked-storage edge case - treat exactly like "not logged in".
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token === null) {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
    } else {
      localStorage.setItem(TOKEN_STORAGE_KEY, token);
    }
  } catch {
    // Nothing useful to do if storage is blocked - the session simply
    // won't persist across a reload, which is a degraded-but-safe outcome.
  }
}

// Set once by the auth hook at app start - lets this module redirect to
// /login on a 401 against an AUTHENTICATED request, without importing
// react-router here (keeps this a plain, router-agnostic fetch client).
let onSessionExpired: (() => void) | null = null;
export function setOnSessionExpired(handler: (() => void) | null): void {
  onSessionExpired = handler;
}

export class ApiRequestError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  headers.set('Content-Type', 'application/json');
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const resp = await fetch(`${API_BASE_URL}${path}`, { ...init, headers });

  if (resp.status === 401) {
    // Only a session-expiry redirect when a token was actually attached -
    // a bare 401 on /api/auth/login itself (wrong credentials) is a
    // normal failed-login outcome the login form handles directly, never
    // a reason to bounce the user who is already ON the login page.
    if (token) {
      setStoredToken(null);
      onSessionExpired?.();
    }
  }

  let body: unknown = null;
  try {
    body = await resp.json();
  } catch {
    // No/invalid JSON body - fine for a 204 or an unexpected response shape.
  }

  if (!resp.ok) {
    const message = (body as { error?: string } | null)?.error ?? `Request failed (${resp.status})`;
    throw new ApiRequestError(resp.status, message);
  }

  return body as T;
}

export const apiClient = {
  get: <T>(path: string) => request<T>(path, { method: 'GET' }),
  post: <T>(path: string, body?: unknown) =>
    request<T>(path, { method: 'POST', body: body !== undefined ? JSON.stringify(body) : undefined }),
  put: <T>(path: string, body?: unknown) =>
    request<T>(path, { method: 'PUT', body: body !== undefined ? JSON.stringify(body) : undefined }),
  delete: <T>(path: string, body?: unknown) =>
    request<T>(path, { method: 'DELETE', body: body !== undefined ? JSON.stringify(body) : undefined }),
};

export { API_BASE_URL };
