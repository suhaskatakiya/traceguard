import { Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout.jsx";
import { ToastProvider } from "./components/ToastContext.jsx";
import AnalyticsPage from "./pages/AnalyticsPage.jsx";
import DashboardPage from "./pages/DashboardPage.jsx";
import EvidencePage from "./pages/EvidencePage.jsx";
import ReportsPage from "./pages/ReportsPage.jsx";
import ScenariosPage from "./pages/ScenariosPage.jsx";
import TimelinePage from "./pages/TimelinePage.jsx";
import TriagePage from "./pages/TriagePage.jsx";

export default function App() {
  return (
    <ToastProvider>
      <Layout>
        {({ refreshKey }) => (
          <Routes>
            <Route path="/" element={<Navigate to="/dashboard" replace />} />
            <Route path="/dashboard" element={<DashboardPage refreshKey={refreshKey} />} />
            <Route path="/evidence" element={<EvidencePage refreshKey={refreshKey} />} />
            <Route path="/timeline" element={<TimelinePage refreshKey={refreshKey} />} />
            <Route path="/scenarios" element={<ScenariosPage refreshKey={refreshKey} />} />
            <Route path="/analytics" element={<AnalyticsPage refreshKey={refreshKey} />} />
            <Route path="/analytics/triage" element={<TriagePage refreshKey={refreshKey} />} />
            <Route path="/reports" element={<ReportsPage refreshKey={refreshKey} />} />
            <Route path="*" element={<Navigate to="/dashboard" replace />} />
          </Routes>
        )}
      </Layout>
    </ToastProvider>
  );
}
