import { Outlet } from 'react-router-dom';

import { Header } from './Header';
import { NavSidebar } from './NavSidebar';

export function AppShell() {
  return (
    <div className="flex min-h-screen bg-athens-gray">
      <NavSidebar />
      <div className="flex flex-1 flex-col">
        <Header />
        <main className="flex-1 p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
