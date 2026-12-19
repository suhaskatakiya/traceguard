import { useCallback, useEffect, useState } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { api } from "../services/api.js";
import {
  ChartIcon,
  ClockIcon,
  CloseIcon,
  DashboardIcon,
  DatabaseIcon,
  FileTextIcon,
  LayersIcon,
  MenuIcon,
  RefreshIcon,
  ShieldIcon,
  TimerIcon,
} from "./Icons.jsx";

const NAV_ITEMS = [
  { to: "/dashboard", label: "Overview", icon: DashboardIcon },
  { to: "/evidence", label: "Evidence", icon: DatabaseIcon },
  { to: "/timeline", label: "Timeline", icon: ClockIcon },
  { to: "/scenarios", label: "Scenarios", icon: LayersIcon },
  { to: "/analytics", label: "Analytics", icon: ChartIcon, end: true },
  { to: "/analytics/triage", label: "Triage Evaluation", icon: TimerIcon },
  { to: "/reports", label: "Reports", icon: FileTextIcon },
];

const ROUTE_TITLES = {
  "/dashboard": "Investigation Overview",
  "/evidence": "Evidence Management",
  "/timeline": "Unified Incident Timeline",
  "/scenarios": "Synthetic Incident Scenarios",
  "/analytics": "Parsing-Gap Analytics",
  "/analytics/triage": "Triage-Time Evaluation",
  "/reports": "PDF Incident Reports",
};

export function Layout({ children }) {
  const location = useLocation();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [health, setHealth] = useState({ status: "checking", data: null });
  const [refreshKey, setRefreshKey] = useState(0);

  const checkHealth = useCallback(async () => {
    setHealth((prev) => ({ ...prev, status: "checking" }));
    try {
      const data = await api.getHealth();
      setHealth({ status: "online", data });
    } catch {
      setHealth({ status: "offline", data: null });
    }
  }, []);

  useEffect(() => {
    checkHealth();
  }, [checkHealth]);

  const pageTitle = ROUTE_TITLES[location.pathname] || "TraceGuard";

  const handleRefresh = () => {
    checkHealth();
    setRefreshKey((k) => k + 1);
  };

  return (
    <div className="flex min-h-screen bg-[#0b1120] text-slate-100">
      {/* Mobile backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-950/70 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex flex-col border-r border-slate-800/90 bg-slate-950 transition-all duration-200 lg:static ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"
        } ${collapsed ? "lg:w-[72px]" : "w-64"}`}
      >
        <div className="flex h-16 items-center justify-between border-b border-slate-800/90 px-4">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-400 ring-1 ring-cyan-500/30">
              <ShieldIcon className="h-5 w-5" />
            </div>
            {!collapsed && (
              <div className="min-w-0">
                <p className="truncate text-sm font-bold tracking-tight text-white">TraceGuard</p>
                <p className="truncate text-[11px] text-slate-400">DFIR Timeline Platform</p>
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={() => setSidebarOpen(false)}
            className="btn-ghost p-1 lg:hidden"
            aria-label="Close navigation menu"
          >
            <CloseIcon className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 p-3" aria-label="Primary navigation">
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              onClick={() => setSidebarOpen(false)}
              title={collapsed ? label : undefined}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
                  isActive
                    ? "bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/25"
                    : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-100"
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" />
              {!collapsed && <span className="truncate">{label}</span>}
            </NavLink>
          ))}
        </nav>

        <div className="hidden border-t border-slate-800/90 p-3 lg:block">
          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            className="btn-ghost w-full justify-start text-xs text-slate-400"
          >
            {collapsed ? "→" : "← Collapse sidebar"}
          </button>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-slate-800/90 bg-slate-950/85 px-4 backdrop-blur-md lg:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="btn-ghost p-1.5 lg:hidden"
              aria-label="Open navigation menu"
            >
              <MenuIcon className="h-5 w-5" />
            </button>
            <div>
              <h1 className="text-base font-semibold text-white">{pageTitle}</h1>
              <p className="hidden text-xs text-slate-500 sm:block">
                TraceGuard · Incident Timeline &amp; Evidence Collection
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium ring-1 ${
                health.status === "online"
                  ? "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30"
                  : health.status === "checking"
                  ? "bg-amber-500/15 text-amber-300 ring-amber-500/30"
                  : "bg-rose-500/15 text-rose-300 ring-rose-500/30"
              }`}
              title={
                health.data?.timestamp_utc
                  ? `API v${health.data.version} · ${health.data.timestamp_utc}`
                  : "Backend API connectivity status"
              }
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  health.status === "online"
                    ? "bg-emerald-400"
                    : health.status === "checking"
                    ? "bg-amber-400"
                    : "bg-rose-400"
                }`}
              />
              {health.status === "online"
                ? `API Online`
                : health.status === "checking"
                ? "Checking…"
                : "API Offline"}
            </span>
            <button
              type="button"
              onClick={handleRefresh}
              className="btn-secondary px-2.5 py-1.5 text-xs"
              aria-label="Refresh page data"
            >
              <RefreshIcon className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Refresh</span>
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 lg:px-6">
          {typeof children === "function" ? children({ refreshKey, apiStatus: health.status }) : children}
        </main>
      </div>
    </div>
  );
}
