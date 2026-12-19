import { useCallback, useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { EmptyState, ErrorBanner, LoadingState, StatCard } from "../components/FeedbackStates.jsx";
import { SearchIcon } from "../components/Icons.jsx";
import { StatusBadge } from "../components/StatusBadge.jsx";
import { api } from "../services/api.js";
import { formatPct, humanSourceType } from "../utils/formatters.js";

const TOOLTIP_STYLE = {
  backgroundColor: "#0f172a",
  border: "1px solid #334155",
  borderRadius: "8px",
  color: "#e2e8f0",
  fontSize: "12px",
};

export default function AnalyticsPage({ refreshKey }) {
  const [filters, setFilters] = useState({
    evidence_id: "",
    source_type: "",
    parser_name: "",
    scenario_id: "",
    scenario_run_id: "",
  });
  const [applied, setApplied] = useState(filters);

  const [detailGapType, setDetailGapType] = useState("");
  const [detailCategory, setDetailCategory] = useState("");
  const [detailSearch, setDetailSearch] = useState("");
  const [detailPage, setDetailPage] = useState(1);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [summary, setSummary] = useState(null);
  const [bySource, setBySource] = useState(null);
  const [byCategory, setByCategory] = useState(null);
  const [details, setDetails] = useState({ items: [], total: 0, page: 1, page_size: 20, total_pages: 0 });

  const loadAnalytics = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sum, src, cat, det] = await Promise.all([
        api.getGapSummary(applied),
        api.getGapsBySource(applied),
        api.getGapsByCategory(applied),
        api.getGapDetails({
          ...applied,
          gap_type: detailGapType || undefined,
          category: detailCategory || undefined,
          search: detailSearch.trim() || undefined,
          page: detailPage,
          page_size: 20,
        }),
      ]);
      setSummary(sum);
      setBySource(src);
      setByCategory(cat);
      setDetails(det);
    } catch (err) {
      setError(err.message || "Failed to load analytics.");
    } finally {
      setLoading(false);
    }
  }, [applied, detailGapType, detailCategory, detailSearch, detailPage]);

  useEffect(() => {
    loadAnalytics();
  }, [loadAnalytics, refreshKey]);

  const applyFilters = (e) => {
    e.preventDefault();
    setDetailPage(1);
    setApplied({ ...filters });
  };

  const clearFilters = () => {
    const empty = {
      evidence_id: "",
      source_type: "",
      parser_name: "",
      scenario_id: "",
      scenario_run_id: "",
    };
    setFilters(empty);
    setApplied(empty);
    setDetailGapType("");
    setDetailCategory("");
    setDetailSearch("");
    setDetailPage(1);
  };

  return (
    <div className="space-y-6">
      {/* Filters */}
      <form onSubmit={applyFilters} className="card p-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <input
            value={filters.evidence_id}
            onChange={(e) => setFilters({ ...filters, evidence_id: e.target.value })}
            placeholder="Evidence ID (EV-…)"
            className="input-field py-1.5 text-xs"
          />
          <select
            value={filters.source_type}
            onChange={(e) => setFilters({ ...filters, source_type: e.target.value })}
            className="input-field py-1.5 text-xs"
          >
            <option value="">All source types</option>
            <option value="linux_syslog">Linux Syslog</option>
            <option value="apache_access">Apache Access</option>
            <option value="firewall">Firewall</option>
          </select>
          <select
            value={filters.parser_name}
            onChange={(e) => setFilters({ ...filters, parser_name: e.target.value })}
            className="input-field py-1.5 text-xs"
          >
            <option value="">All parsers</option>
            <option value="linux_syslog_parser">linux_syslog_parser</option>
            <option value="apache_access_parser">apache_access_parser</option>
            <option value="firewall_log_parser">firewall_log_parser</option>
          </select>
          <select
            value={filters.scenario_id}
            onChange={(e) => setFilters({ ...filters, scenario_id: e.target.value })}
            className="input-field py-1.5 text-xs"
          >
            <option value="">All scenarios</option>
            <option value="scenario_1">scenario_1</option>
            <option value="scenario_2">scenario_2</option>
            <option value="scenario_3">scenario_3</option>
          </select>
          <input
            value={filters.scenario_run_id}
            onChange={(e) => setFilters({ ...filters, scenario_run_id: e.target.value })}
            placeholder="Run ID (RUN-…)"
            className="input-field py-1.5 text-xs"
          />
        </div>
        <div className="mt-3 flex justify-end gap-2">
          <button type="button" onClick={clearFilters} className="btn-secondary py-1.5 text-xs">
            Clear
          </button>
          <button type="submit" className="btn-primary py-1.5 text-xs">
            Apply Filters
          </button>
        </div>
      </form>

      {error && <ErrorBanner message={error} onRetry={loadAnalytics} />}

      {loading && !summary ? (
        <LoadingState label="Computing gap analytics…" />
      ) : (
        summary && (
          <>
            {/* Summary KPIs (Parsing & Normalization strictly separated) */}
            <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
              <StatCard label="Attempted Records" value={summary.total_attempted_records} accent="slate" />
              <StatCard label="Parsed Events" value={summary.total_parsed_events} accent="cyan" />
              <StatCard label="Parsing Gaps" value={summary.total_parsing_gaps} accent="amber" />
              <StatCard
                label="Parsing Success %"
                value={formatPct(summary.parsing_success_percentage)}
                subtext="N/A when denominator is 0"
                accent="emerald"
              />
              <StatCard
                label="Parsing Gap %"
                value={formatPct(summary.gap_percentage)}
                accent="amber"
              />
              <StatCard
                label="Norm Success %"
                value={formatPct(summary.normalization_success_percentage)}
                subtext={`${summary.total_normalization_gaps} normalization gaps`}
                accent="violet"
              />
            </section>

            {/* Charts / Breakdown */}
            <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <div className="card p-5">
                <h2 className="text-sm font-semibold text-white">Gaps by Source Type</h2>
                <p className="mb-4 text-xs text-slate-400">
                  Parsing gaps (amber) vs. Normalization gaps (violet) kept distinct
                </p>
                {bySource.by_source_type.length === 0 ? (
                  <EmptyState title="No source data" description="Parse evidence to see per-source metrics." />
                ) : (
                  <div className="h-60">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={bySource.by_source_type} margin={{ top: 8, right: 12, left: -12, bottom: 4 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis dataKey="source_type" tick={{ fill: "#94a3b8", fontSize: 11 }} axisLine={{ stroke: "#334155" }} />
                        <YAxis allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 12 }} axisLine={{ stroke: "#334155" }} />
                        <Tooltip contentStyle={TOOLTIP_STYLE} />
                        <Bar dataKey="parsing_gaps" name="Parsing Gaps" fill="#f59e0b" radius={[4, 4, 0, 0]} />
                        <Bar dataKey="normalization_gaps" name="Normalization Gaps" fill="#8b5cf6" radius={[4, 4, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                )}
              </div>

              <div className="card p-5">
                <h2 className="text-sm font-semibold text-white">By Category Breakdown</h2>
                <p className="mb-4 text-xs text-slate-400">Exact counts separated by gap stage</p>
                <div className="space-y-4 text-xs">
                  <div>
                    <p className="mb-1.5 font-semibold uppercase tracking-wider text-amber-300">
                      Parsing Gap Categories
                    </p>
                    {byCategory.parsing_gap_categories.length === 0 ? (
                      <p className="text-slate-500">None recorded.</p>
                    ) : (
                      <div className="space-y-1">
                        {byCategory.parsing_gap_categories.map((c) => (
                          <div
                            key={`${c.category}-${c.error_code}`}
                            className="flex justify-between rounded border border-slate-800 bg-slate-950/50 px-3 py-1.5"
                          >
                            <span className="font-mono text-slate-200">{c.category}</span>
                            <span className="font-semibold text-amber-300">{c.count}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                  <div>
                    <p className="mb-1.5 font-semibold uppercase tracking-wider text-violet-300">
                      Normalization Gap Categories
                    </p>
                    {byCategory.normalization_gap_categories.length === 0 ? (
                      <p className="text-slate-500">None recorded.</p>
                    ) : (
                      <div className="space-y-1">
                        {byCategory.normalization_gap_categories.map((c) => (
                          <div
                            key={`${c.category}-${c.error_code}`}
                            className="flex justify-between rounded border border-slate-800 bg-slate-950/50 px-3 py-1.5"
                          >
                            <span className="font-mono text-slate-200">
                              {c.category} <span className="text-slate-500">({c.error_code})</span>
                            </span>
                            <span className="font-semibold text-violet-300">{c.count}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </section>

            {/* Per-Parser Table */}
            <section className="card overflow-hidden">
              <div className="border-b border-slate-800 px-5 py-4">
                <h2 className="text-sm font-semibold text-white">Metrics by Parser</h2>
              </div>
              {bySource.by_parser.length === 0 ? (
                <div className="p-6">
                  <EmptyState title="No parser metrics" description="Parse evidence files to populate this table." />
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 bg-slate-950/60 uppercase text-slate-400">
                      <tr>
                        <th className="px-4 py-3">Source Type</th>
                        <th className="px-4 py-3">Parser</th>
                        <th className="px-4 py-3">Parsed</th>
                        <th className="px-4 py-3">Parsing Gaps</th>
                        <th className="px-4 py-3">Norm Gaps</th>
                        <th className="px-4 py-3">Success %</th>
                        <th className="px-4 py-3">Gap %</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {bySource.by_parser.map((row) => (
                        <tr key={`${row.source_type}-${row.parser_name}`} className="hover:bg-slate-800/30">
                          <td className="px-4 py-3 text-slate-200">{humanSourceType(row.source_type)}</td>
                          <td className="px-4 py-3 font-mono text-cyan-300">{row.parser_name}</td>
                          <td className="px-4 py-3 text-slate-200">{row.parsed_events}</td>
                          <td className="px-4 py-3 text-amber-300">{row.parsing_gaps}</td>
                          <td className="px-4 py-3 text-violet-300">{row.normalization_gaps}</td>
                          <td className="px-4 py-3 text-emerald-300">{formatPct(row.parsing_success_percentage)}</td>
                          <td className="px-4 py-3 text-slate-300">{formatPct(row.gap_percentage)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            {/* Searchable Gap Details */}
            <section className="card overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-5 py-4">
                <h2 className="text-sm font-semibold text-white">Individual Gap Details ({details.total})</h2>
                <div className="flex flex-wrap gap-2">
                  <select
                    value={detailGapType}
                    onChange={(e) => {
                      setDetailGapType(e.target.value);
                      setDetailPage(1);
                    }}
                    className="input-field w-40 py-1.5 text-xs"
                  >
                    <option value="">All gap types</option>
                    <option value="parsing">Parsing gaps</option>
                    <option value="normalization">Normalization gaps</option>
                  </select>
                  <input
                    value={detailCategory}
                    onChange={(e) => {
                      setDetailCategory(e.target.value);
                      setDetailPage(1);
                    }}
                    placeholder="Category…"
                    className="input-field w-40 py-1.5 text-xs"
                  />
                  <div className="relative">
                    <SearchIcon className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-500" />
                    <input
                      value={detailSearch}
                      onChange={(e) => {
                        setDetailSearch(e.target.value);
                        setDetailPage(1);
                      }}
                      placeholder="Search raw/reason…"
                      className="input-field w-48 py-1.5 pl-8 text-xs"
                    />
                  </div>
                </div>
              </div>

              {details.items.length === 0 ? (
                <div className="p-6">
                  <EmptyState title="No gaps match the current filters" description="Try clearing the search or category filter." />
                </div>
              ) : (
                <>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-800 bg-slate-950/60 uppercase text-slate-400">
                        <tr>
                          <th className="px-4 py-3">Type</th>
                          <th className="px-4 py-3">File : Line</th>
                          <th className="px-4 py-3">Category</th>
                          <th className="px-4 py-3">Reason</th>
                          <th className="px-4 py-3">Raw Record</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {details.items.map((item) => (
                          <tr key={`${item.gap_type}-${item.gap_id}`} className="hover:bg-slate-800/30">
                            <td className="px-4 py-3"><StatusBadge value={item.gap_type} /></td>
                            <td className="px-4 py-3 font-mono text-cyan-300">
                              {item.original_filename}:{item.source_line_number}
                            </td>
                            <td className="px-4 py-3 font-mono text-slate-200">{item.category}</td>
                            <td className="max-w-xs px-4 py-3 text-slate-300">{item.reason}</td>
                            <td className="max-w-sm truncate px-4 py-3 font-mono text-slate-400" title={item.raw_record || ""}>
                              {item.raw_record || "—"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {details.total_pages > 1 && (
                    <div className="flex items-center justify-between border-t border-slate-800 px-5 py-3 text-xs text-slate-400">
                      <span>Page {details.page} of {details.total_pages}</span>
                      <div className="flex gap-2">
                        <button
                          type="button"
                          disabled={detailPage <= 1}
                          onClick={() => setDetailPage((p) => Math.max(1, p - 1))}
                          className="btn-secondary px-2.5 py-1 text-xs"
                        >
                          Previous
                        </button>
                        <button
                          type="button"
                          disabled={detailPage >= details.total_pages}
                          onClick={() => setDetailPage((p) => p + 1)}
                          className="btn-secondary px-2.5 py-1 text-xs"
                        >
                          Next
                        </button>
                      </div>
                    </div>
                  )}
                </>
              )}
            </section>
          </>
        )
      )}
    </div>
  );
}
