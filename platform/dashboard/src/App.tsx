import { Route, Routes } from 'react-router-dom';

import { AppShell } from './components/AppShell';
import { ProtectedRoute } from './components/ProtectedRoute';
import { AlertsPage } from './pages/AlertsPage';
import { DashboardPage } from './pages/DashboardPage';
import { HoneyFilesPage } from './pages/HoneyFilesPage';
import { IntegrationsPage } from './pages/IntegrationsPage';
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
        <Route path="honey-files" element={<HoneyFilesPage />} />
        <Route path="threat-intelligence" element={<ThreatIntelligencePage />} />
        <Route path="integrations" element={<IntegrationsPage />} />
      </Route>
    </Routes>
  );
}
