import { useAuth } from '../hooks/useAuth';
import { useAIRDREventStream } from '../hooks/useAIRDREventStream';

export function Header() {
  const { username, role, logout } = useAuth();
  const { connected } = useAIRDREventStream(true);

  return (
    <header className="flex h-14 items-center justify-between border-b border-iron bg-white px-6">
      <div className="flex items-center gap-2 text-xs text-gray-500">
        <span className={`h-2 w-2 rounded-full ${connected ? 'bg-green-500' : 'bg-gray-300'}`} />
        {connected ? 'Live' : 'Reconnecting…'}
      </div>
      <div className="flex items-center gap-3 text-sm">
        <span className="text-gray-700">
          {username} <span className="text-gray-400">({role})</span>
        </span>
        <button type="button" onClick={logout} className="font-medium text-gray-500 hover:text-gray-900">
          Sign out
        </button>
      </div>
    </header>
  );
}
