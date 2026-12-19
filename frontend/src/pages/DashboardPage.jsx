import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { EmptyState, ErrorBanner, LoadingState, StatCard } from "../components/FeedbackStates.jsx";
import { StatusBadge } from "../components/StatusBadge.jsx";
import { api } from "../services/api.js";
import { formatBytes, formatPct, formatUtc, humanSourceType, shortHash } from "../utils/formatters.js";

const TOOLTIP_STYLE = {
  backgroundColor: "#0f172a",
  border: "1px solid #334155",
  borderRadius: "8px",
  color: "#e2e8f0",
  fontSize: "12px",
};

const INTEGRITY_COLORS = {
  VERIFIED: "#34d399",
  COLLECTED: "#38bdf8",
  MISMATCH: "#fb7185",
  MISSING: "#f43f5e",
  pending: "#94a3b8",
};

export default function DashboardPage({ refreshKey }) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [data, setData] = useState(null);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [summary, gapSummary, bySource, byCategory, scenarios, evidenceRes] = await Promise.all([
        api.getTimelineSummary(),
        api.getGapSummary(),
        api.getGapsBySource(),
        api.getGapsByCategory(),
        api.listScenarios(),
        api.listEvidence({ page: 1, page_size: 100 }),
      ]);

      const verifiedCount = (evidenceRes.items || []).filter(
        (item) => item.integrity_status === "VERIFIED"
      ).length;

      const integrityCounts = {};
      (evidenceRes.items || []).forEach((item) => {
        const key = item.integrity_status || "UNKNOWN";
        integrityCounts[key] = (integrityCounts[key] || 0) + 1;
      });

      setData({
        summary,
        gapSummary,
        bySource,
        byCategory,
        scenarios,
        recentEvidence: (evidenceRes.items || []).slice(0, 5),
        evidenceTotal: evidenceRes.total || 0,
        evidenceSampledCount: (evidenceRes.items || []).length,
        verifiedCount,
        integrityData: Object.entries(integrityCounts).map(([status, count]) => ({
          status,
          count,
        })),
      });
    } catch (err) {
      setError(err.message || "Failed to load dashboard data.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard, refreshKey]);

  if (loading && !data) return <LoadingState label="Loading investigation overview…" />;
  if (error) return <ErrorBanner message={error} onRetry={loadDashboard} />;
  if (!data) return null;

  const { summary, gapSummary, bySource, byCategory, scenarios, recentEvidence, integrityData } = data;

  const sourceChartData = [
    { name: "Linux Syslog", count: summary.linux_syslog_events || 0 },
    { name: "Apache Access", count: summary.apache_access_events || 0 },
    { name: "Firewall", count: summary.firewall_events || 0 },
  ].filter((d) => d.count > 0 || summary.total_parsed_events === 0);

  const parseOutcomeData = [
    { name: "Parsed Events", value: gapSummary.total_parsed_events || 0, color: "#22d3ee" },
    { name: "Parsing Gaps", value: gapSummary.total_parsing_gaps || 0, color: "#f59e0b" },
  ].filter((d) => d.value > 0);

  const categoryChartData = (byCategory.parsing_gap_categories || []).map((item) => ({
    name: item.category,
    count: item.count,
  }));

  const isPartialEvidencePage = data.evidenceTotal > data.evidenceSampledCount;
  const verifiedSubtext = isPartialEvidencePage
    ? `Counted across latest ${data.evidenceSampledCount} of ${data.evidenceTotal} files`
    : `${data.verifiedCount} of ${data.evidenceTotal} evidence files`;

  return (
    <div className="space-y-6">
      {/* KPI Summary Cards */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Evidence Files" value={summary.total_evidence_files} accent="cyan" />
        <StatCard
          label="Parsed Events"
          value={summary.total_parsed_events}
          subtext={`${summary.total_normalized_events} normalized`}
          accent="slate"
        />
        <StatCard
          label="Parsing Gaps"
          value={gapSummary.total_parsing_gaps}
          subtext={`Gap rate: ${formatPct(gapSummary.gap_percentage)}`}
          accent="amber"
        />
        <StatCard
          label="Normalization Gaps"
          value={gapSummary.total_normalization_gaps}
          subtext={`Resolved: ${formatPct(gapSummary.normalization_success_percentage)}`}
          accent="violet"
        />
        <StatCard
          label="Verified Files"
          value={isPartialEvidencePage ? `${data.verifiedCount}*` : data.verifiedCount}
          subtext={verifiedSubtext}
          accent="emerald"
        />
        <StatCard
          label="Scenarios"
          value={scenarios.length}
          subtext="Synthetic DFIR labs"
          accent="cyan"
        />
      </section>

      {/* Visualizations */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Events by Source Type */}
        <div className="card p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-white">Parsed Events by Source Type</h2>
              <p className="text-xs text-slate-400">Live counts from /api/timeline/summary</p>
            </div>
          </div>
          {summary.total_parsed_events === 0 ? (
            <EmptyState
              title="No parsed events yet"
              description="Upload and parse logs in Evidence, or run a synthetic scenario."
            />
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={sourceChartData} margin={{ top: 8, right: 12, left: -12, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="name" tick={{ fill: "#94a3b8", fontSize: 12 }} axisLine={{ stroke: "#334155" }} />
                  <YAxis allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 12 }} axisLine={{ stroke: "#334155" }} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: "#1e293b", opacity: 0.4 }} />
                  <Bar dataKey="count" name="Events" fill="#22d3ee" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* Parsing Success vs Gaps */}
        <div className="card p-5">
          <div className="mb-4">
            <h2 className="text-sm font-semibold text-white">Parsing Success vs. Parsing Gaps</h2>
            <p className="text-xs text-slate-400">
              Success rate: {formatPct(gapSummary.parsing_success_percentage)} (normalization gaps excluded)
            </p>
          </div>
          {parseOutcomeData.length === 0 ? (
            <EmptyState
              title="No attempted records yet"
              description="Counts appear once evidence files are parsed."
            />
          ) : (
            <div className="flex h-64 flex-col items-center justify-center sm:flex-row">
              <div className="h-56 w-full sm:w-2/3">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={parseOutcomeData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={52}
                      outerRadius={80}
                      paddingAngle={2}
                    >
                      {parseOutcomeData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="space-y-2 text-xs">
                {parseOutcomeData.map((entry) => (
                  <div key={entry.name} className="flex items-center gap-2">
                    <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: entry.color }} />
                    <span className="text-slate-300">{entry.name}:</span>
                    <span className="font-semibold text-white">{entry.value}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Parsing Gaps by Category */}
        <div className="card p-5">
          <div className="mb-4">
            <h2 className="text-sm font-semibold text-white">Parsing Gaps by Category</h2>
            <p className="text-xs text-slate-400">From /api/analytics/gaps/by-category</p>
          </div>
          {categoryChartData.length === 0 ? (
            <EmptyState
              title="No parsing gaps recorded"
              description="Malformed or undecodable lines will be categorized here after parsing."
            />
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categoryChartData} layout="vertical" margin={{ top: 8, right: 16, left: 24, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 12 }} axisLine={{ stroke: "#334155" }} />
                  <YAxis type="category" dataKey="name" width={130} tick={{ fill: "#94a3b8", fontSize: 11 }} axisLine={{ stroke: "#334155" }} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: "#1e293b", opacity: 0.4 }} />
                  <Bar dataKey="count" name="Gaps" fill="#f59e0b" radius={[0, 6, 6, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* Evidence Integrity Status */}
        <div className="card p-5">
          <div className="mb-4">
            <h2 className="text-sm font-semibold text-white">Evidence Integrity Status</h2>
            <p className="text-xs text-slate-400">
              {isPartialEvidencePage
                ? `Sampled from latest ${data.evidenceSampledCount} evidence records`
                : "All collected evidence records"}
            </p>
          </div>
          {integrityData.length === 0 ? (
            <EmptyState
              title="No evidence files collected"
              description="Upload a .log, .txt, or .json file to begin integrity tracking."
            />
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={integrityData} margin={{ top: 8, right: 12, left: -12, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="status" tick={{ fill: "#94a3b8", fontSize: 12 }} axisLine={{ stroke: "#334155" }} />
                  <YAxis allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 12 }} axisLine={{ stroke: "#334155" }} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: "#1e293b", opacity: 0.4 }} />
                  <Bar dataKey="count" name="Files" radius={[6, 6, 0, 0]}>
                    {integrityData.map((entry) => (
                      <Cell key={entry.status} fill={INTEGRITY_COLORS[entry.status] || "#38bdf8"} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </section>

      {/* Recent Evidence */}
      <section className="card overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-white">Recent Evidence Files</h2>
            <p className="text-xs text-slate-400">Latest collected artifacts from /api/evidence</p>
          </div>
          <Link to="/evidence" className="btn-secondary py-1.5 text-xs">
            Manage Evidence →
          </Link>
        </div>
        {recentEvidence.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No evidence collected yet"
              description="Go to Evidence to upload log files, or run one of the three synthetic scenarios."
              action={
                <div className="flex gap-2">
                  <Link to="/evidence" className="btn-primary text-xs">
                    Upload Evidence
                  </Link>
                  <Link to="/scenarios" className="btn-secondary text-xs">
                    Open Scenarios
                  </Link>
                </div>
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 bg-slate-950/60 text-xs uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-5 py-3">Filename</th>
                  <th className="px-5 py-3">Evidence ID</th>
                  <th className="px-5 py-3">Source Type</th>
                  <th className="px-5 py-3">Size</th>
                  <th className="px-5 py-3">SHA-256 Fingerprint</th>
                  <th className="px-5 py-3">Integrity</th>
                  <th className="px-5 py-3">Collected (UTC)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {recentEvidence.map((item) => (
                  <tr key={item.evidence_id} className="hover:bg-slate-800/30">
                    <td className="px-5 py-3 font-medium text-slate-100">{item.original_filename}</td>
                    <td className="px-5 py-3 font-mono text-xs text-cyan-300">{item.evidence_id}</td>
                    <td className="px-5 py-3 text-slate-300">{humanSourceType(item.source_type)}</td>
                    <td className="px-5 py-3 text-slate-400">{formatBytes(item.file_size)}</td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-400" title={item.sha256_hash}>
                      {shortHash(item.sha256_hash, 10)}
                    </td>
                    <td className="px-5 py-3">
                      <StatusBadge value={item.integrity_status} />
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-400">
                      {formatUtc(item.collection_timestamp_utc)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Descriptive Stats Note */}
      <p className="text-xs text-slate-500">
        {summary.note} By-source breakdown loaded for {bySource.by_source_type?.length || 0} active
        source type(s).
      </p>
    </div>
  );
}
