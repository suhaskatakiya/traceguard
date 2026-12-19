import { useEffect, useState } from "react";
import { Route, Routes } from "react-router-dom";

const MODULES = [
  "Evidence ingestion & byte-for-byte preservation",
  "SHA-256 hashing & integrity verification",
  "Linux Syslog, Apache access & firewall log parsers",
  "UTC normalization & explicit clock-offset correction",
  "Standardized event schema & chronological timeline",
  "Cross-source correlation & parsing-gap analysis",
  "Manual vs. automated triage-time comparison",
  "PDF incident report generation (ReportLab)",
];

function HomePage() {
  const [health, setHealth] = useState({ state: "checking", data: null });

  useEffect(() => {
    let active = true;
    fetch("/api/health")
      .then((res) => {
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        return res.json();
      })
      .then((data) => {
        if (active) {
          setHealth({ state: "online", data });
        }
      })
      .catch(() => {
        if (active) {
          setHealth({ state: "offline", data: null });
        }
      });

    return () => {
      active = false;
    };
  }, []);

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100">
      <div className="mx-auto max-w-4xl px-6 py-16">
        <header className="mb-10 border-b border-slate-800 pb-6">
          <p className="text-xs font-semibold uppercase tracking-widest text-cyan-400">
            Phase 1 — Project Initialization
          </p>
          <h1 className="mt-2 text-3xl font-bold tracking-tight text-white">
            TraceGuard
          </h1>
          <p className="mt-2 text-slate-400">
            Incident Timeline and Evidence Collection for Small Teams
          </p>
        </header>

        <section className="mb-8 rounded-xl border border-slate-800 bg-slate-900/70 p-6">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
                Backend API Status
              </h2>
              <p className="mt-1 text-sm text-slate-400">
                Endpoint: <code className="text-cyan-300">GET /api/health</code>
              </p>
            </div>
            <span
              className={`inline-flex items-center rounded-full px-3 py-1 text-xs font-medium ${
                health.state === "online"
                  ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30"
                  : health.state === "checking"
                  ? "bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30"
                  : "bg-rose-500/15 text-rose-300 ring-1 ring-rose-500/30"
              }`}
            >
              {health.state === "online"
                ? `Online (v${health.data.version})`
                : health.state === "checking"
                ? "Checking..."
                : "Offline"}
            </span>
          </div>
          {health.state === "online" && (
            <p className="mt-3 text-xs text-slate-500">
              UTC server time: {health.data.timestamp_utc}
            </p>
          )}
          {health.state === "offline" && (
            <p className="mt-3 text-xs text-slate-400">
              Start the FastAPI backend on port 8000 to verify live API connectivity.
            </p>
          )}
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
            Planned DFIR Modules
          </h2>
          <ul className="mt-4 grid gap-2 text-sm text-slate-300 sm:grid-cols-2">
            {MODULES.map((item) => (
              <li
                key={item}
                className="rounded-lg border border-slate-800/80 bg-slate-950/60 px-3 py-2"
              >
                {item}
              </li>
            ))}
          </ul>
        </section>
      </div>
    </main>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<HomePage />} />
    </Routes>
  );
}
