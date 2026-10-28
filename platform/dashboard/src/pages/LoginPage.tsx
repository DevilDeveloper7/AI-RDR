import { useState, type FormEvent } from 'react';
import { Navigate, useNavigate } from 'react-router-dom';

import { ApiRequestError } from '../lib/apiClient';
import { useAuth } from '../hooks/useAuth';

export function LoginPage() {
  const { isAuthenticated, login } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  if (isAuthenticated) {
    return <Navigate to="/" replace />;
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setIsSubmitting(true);
    try {
      await login(username, password);
      navigate('/', { replace: true });
    } catch (err) {
      // The backend deliberately never discloses which field was wrong
      // (backend/app.py's own login route comment) - show its message
      // verbatim, don't try to be more specific than it is.
      setError(err instanceof ApiRequestError ? err.message : 'Login failed');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
      <form onSubmit={handleSubmit} className="card" style={{ width: '100%', maxWidth: 380, padding: 28 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 22 }}>
          <div
            style={{
              width: 30,
              height: 30,
              borderRadius: 8,
              background: 'var(--primary-red)',
              color: '#fff',
              display: 'grid',
              placeItems: 'center',
              fontSize: 14,
              fontWeight: 700,
            }}
          >
            R
          </div>
          <span style={{ fontSize: 16, fontWeight: 650 }}>AI-RDR Dashboard</span>
        </div>

        <label htmlFor="username" style={{ display: 'block', fontSize: 14, marginBottom: 6 }}>
          Username
        </label>
        <input
          id="username"
          className="ta"
          style={{ minHeight: 'unset', height: 42, marginBottom: 16, resize: 'none' }}
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          autoComplete="username"
          required
        />

        <label htmlFor="password" style={{ display: 'block', fontSize: 14, marginBottom: 6 }}>
          Password
        </label>
        <input
          id="password"
          type="password"
          className="ta"
          style={{ minHeight: 'unset', height: 42, marginBottom: 16, resize: 'none' }}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="current-password"
          required
        />

        {error && <p style={{ color: 'var(--primary-red)', fontSize: 14, marginBottom: 16 }}>{error}</p>}

        <button type="submit" className="btn p" disabled={isSubmitting} style={{ width: '100%' }}>
          {isSubmitting ? 'Signing in…' : 'Sign in'}
        </button>
      </form>
    </div>
  );
}
