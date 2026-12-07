import { Route, Routes } from 'react-router-dom';

import { AppShell } from './components/AppShell';
import { ProtectedRoute } from './components/ProtectedRoute';
import { AlertsPage } from './pages/AlertsPage';
import { ControlPanelPage } from './pages/ControlPanelPage';
import { DashboardPage } from './pages/DashboardPage';
import { HoneyFilesPage } from './pages/HoneyFilesPage';
import { HostsPage } from './pages/HostsPage';
import { IntegrationsPage } from './pages/IntegrationsPage';
import { LiveEventStreamPage } from './pages/LiveEventStreamPage';
import { LoginPage } from './pages/LoginPage';
import { ResponsePage } from './pages/ResponsePage';
import { ShapPage } from './pages/ShapPage';
import { ThreatIntelligencePage } from './pages/ThreatIntelligencePage';

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        path="/"
        element={
          <ProtectedRoute>
            <AppShell />
          </ProtectedRoute>
        }
      >
        <Route index element={<DashboardPage />} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="alerts/:actionId/response" element={<ResponsePage />} />
        <Route path="alerts/:actionId/shap" element={<ShapPage />} />
        <Route path="hosts" element={<HostsPage />} />
        <Route path="event-stream" element={<LiveEventStreamPage />} />
        <Route path="honey-files" element={<HoneyFilesPage />} />
        <Route path="threat-intelligence" element={<ThreatIntelligencePage />} />
        <Route path="integrations" element={<IntegrationsPage />} />
        <Route
          path="control-panel"
          element={
            <ProtectedRoute requiredRole="administrator">
              <ControlPanelPage />
            </ProtectedRoute>
          }
        />
      </Route>
    </Routes>
  );
}
