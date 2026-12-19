import { Fragment, useCallback, useEffect, useState } from "react";
import { EmptyState, ErrorBanner, LoadingState } from "../components/FeedbackStates.jsx";
import { ChevronDownIcon, SearchIcon } from "../components/Icons.jsx";
import { StatusBadge } from "../components/StatusBadge.jsx";
import { api } from "../services/api.js";
import { humanSourceType } from "../utils/formatters.js";

const INITIAL_FILTERS = {
  start_utc: "",
  end_utc: "",
  evidence_id: "",
  source_type: "",
  event_type: "",
  severity: "",
  source_ip: "",
  destination_ip: "",
  username: "",
  hostname: "",
  search: "",
};

export default function TimelinePage({ refreshKey }) {
  const [activeTab, setActiveTab] = useState("timeline"); // timeline | unresolved | correlations

  // Filters
  const [draftFilters, setDraftFilters] = useState(INITIAL_FILTERS);
  const [appliedFilters, setAppliedFilters] = useState(INITIAL_FILTERS);
  const [page, setPage] = useState(1);

  // Timeline data
  const [timeline, setTimeline] = useState({ items: [], total: 0, page: 1, page_size: 25, total_pages: 0 });
  const [timelineLoading, setTimelineLoading] = useState(true);
  const [timelineError, setTimelineError] = useState(null);
  const [expandedEventId, setExpandedEventId] = useState(null);

  // Unresolved data
  const [unresolved, setUnresolved] = useState({ items: [], total: 0, page: 1, page_size: 25, total_pages: 0 });
  const [unresolvedPage, setUnresolvedPage] = useState(1);
  const [unresolvedLoading, setUnresolvedLoading] = useState(false);

  // Correlations data
  const [corrWindow, setCorrWindow] = useState("300");
  const [corrIp, setCorrIp] = useState("");
  const [corrRule, setCorrRule] = useState("");
  const [correlations, setCorrelations] = useState({ items: [], total: 0, time_window_seconds: 300, note: "" });
  const [corrLoading, setCorrLoading] = useState(false);
  const [corrError, setCorrError] = useState(null);
  const [expandedCorrId, setExpandedCorrId] = useState(null);
  const [corrDetailMap, setCorrDetailMap] = useState({});

  const loadTimeline = useCallback(async () => {
    setTimelineLoading(true);
    setTimelineError(null);
    try {
      const data = await api.getTimeline({ ...appliedFilters, page, page_size: 25 });
      setTimeline(data);
    } catch (err) {
      setTimelineError(err.message || "Failed to load unified timeline.");
    } finally {
      setTimelineLoading(false);
    }
  }, [appliedFilters, page]);

  const loadUnresolved = useCallback(async () => {
    setUnresolvedLoading(true);
    try {
      const data = await api.getUnresolvedEvents({
        evidence_id: appliedFilters.evidence_id || undefined,
        source_type: appliedFilters.source_type || undefined,
        page: unresolvedPage,
        page_size: 25,
      });
      setUnresolved(data);
    } catch (err) {
      setTimelineError(err.message || "Failed to load unresolved events.");
    } finally {
      setUnresolvedLoading(false);
    }
  }, [appliedFilters.evidence_id, appliedFilters.source_type, unresolvedPage]);

  const loadCorrelations = useCallback(async () => {
    setCorrLoading(true);
    setCorrError(null);
    try {
      const data = await api.getCorrelations({
        time_window_seconds: Number(corrWindow || 300),
        ip: corrIp.trim() || undefined,
        rule_name: corrRule || undefined,
        evidence_id: appliedFilters.evidence_id || undefined,
      });
      setCorrelations(data);
    } catch (err) {
      setCorrError(err.message || "Failed to load correlations.");
    } finally {
      setCorrLoading(false);
    }
  }, [corrWindow, corrIp, corrRule, appliedFilters.evidence_id]);

  useEffect(() => {
    loadTimeline();
    loadUnresolved();
  }, [loadTimeline, loadUnresolved, refreshKey]);

  useEffect(() => {
    if (activeTab === "correlations") loadCorrelations();
  }, [activeTab, loadCorrelations, refreshKey]);

  const handleToggleCorrelation = async (corrId) => {
    if (expandedCorrId === corrId) {
      setExpandedCorrId(null);
      return;
    }
    setExpandedCorrId(corrId);
    if (!corrDetailMap[corrId]) {
      try {
        const detail = await api.getCorrelationDetail(corrId, {
          time_window_seconds: Number(corrWindow || 300),
        });
        setCorrDetailMap((prev) => ({ ...prev, [corrId]: detail }));
      } catch (err) {
        setCorrError(err.message || "Failed to load correlation detail.");
      }
    }
  };

  const applyFilters = (e) => {
    e.preventDefault();
    setPage(1);
    setUnresolvedPage(1);
    setAppliedFilters({ ...draftFilters });
  };

  const clearFilters = () => {
    setDraftFilters(INITIAL_FILTERS);
    setAppliedFilters(INITIAL_FILTERS);
    setPage(1);
    setUnresolvedPage(1);
  };

  return (
    <div className="space-y-5">
      {/* Tabs */}
      <div className="flex flex-wrap gap-1 border-b border-slate-800">
        {[
          { id: "timeline", label: `Chronological Timeline (${timeline.total})` },
          { id: "unresolved", label: `Unresolved Timestamps (${unresolved.total})` },
          { id: "correlations", label: `Cross-Source Correlations` },
        ].map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id)}
            className={`border-b-2 px-4 py-2.5 text-sm font-medium transition-colors ${
              activeTab === tab.id
                ? "border-cyan-400 text-cyan-300"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* Filters (shared on timeline/unresolved) */}
      {activeTab !== "correlations" && (
        <form onSubmit={applyFilters} className="card space-y-3 p-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-6">
            <div className="xl:col-span-2">
              <label className="mb-1 block text-xs text-slate-400">Free-text Search</label>
              <div className="relative">
                <SearchIcon className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-500" />
                <input
                  value={draftFilters.search}
                  onChange={(e) => setDraftFilters({ ...draftFilters, search: e.target.value })}
                  placeholder="Search message, raw line, user, IP…"
                  className="input-field py-1.5 pl-8 text-xs"
                />
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Start UTC (ISO-8601)</label>
              <input
                value={draftFilters.start_utc}
                onChange={(e) => setDraftFilters({ ...draftFilters, start_utc: e.target.value })}
                placeholder="2026-12-19T10:00:00Z"
                className="input-field py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">End UTC (ISO-8601)</label>
              <input
                value={draftFilters.end_utc}
                onChange={(e) => setDraftFilters({ ...draftFilters, end_utc: e.target.value })}
                placeholder="2026-12-19T12:00:00Z"
                className="input-field py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Source Type</label>
              <select
                value={draftFilters.source_type}
                onChange={(e) => setDraftFilters({ ...draftFilters, source_type: e.target.value })}
                className="input-field py-1.5 text-xs"
              >
                <option value="">All sources</option>
                <option value="linux_syslog">Linux Syslog</option>
                <option value="apache_access">Apache Access</option>
                <option value="firewall">Firewall</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Severity</label>
              <select
                value={draftFilters.severity}
                onChange={(e) => setDraftFilters({ ...draftFilters, severity: e.target.value })}
                className="input-field py-1.5 text-xs"
              >
                <option value="">All severities</option>
                <option value="info">info</option>
                <option value="notice">notice</option>
                <option value="warning">warning</option>
                <option value="error">error</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Evidence ID</label>
              <input
                value={draftFilters.evidence_id}
                onChange={(e) => setDraftFilters({ ...draftFilters, evidence_id: e.target.value })}
                placeholder="EV-…"
                className="input-field py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Event Type</label>
              <input
                value={draftFilters.event_type}
                onChange={(e) => setDraftFilters({ ...draftFilters, event_type: e.target.value })}
                placeholder="ssh_failed_login"
                className="input-field py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Source IP</label>
              <input
                value={draftFilters.source_ip}
                onChange={(e) => setDraftFilters({ ...draftFilters, source_ip: e.target.value })}
                placeholder="192.168.1.50"
                className="input-field py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Destination IP</label>
              <input
                value={draftFilters.destination_ip}
                onChange={(e) => setDraftFilters({ ...draftFilters, destination_ip: e.target.value })}
                placeholder="10.0.0.10"
                className="input-field py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Username</label>
              <input
                value={draftFilters.username}
                onChange={(e) => setDraftFilters({ ...draftFilters, username: e.target.value })}
                placeholder="ops_demo"
                className="input-field py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Hostname</label>
              <input
                value={draftFilters.hostname}
                onChange={(e) => setDraftFilters({ ...draftFilters, hostname: e.target.value })}
                placeholder="srv-auth-01"
                className="input-field py-1.5 text-xs"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-end gap-2">
            <button type="button" onClick={clearFilters} className="btn-secondary py-1.5 text-xs">
              Clear Filters
            </button>
            <button type="submit" className="btn-primary py-1.5 text-xs">
              Apply Filters
            </button>
          </div>
        </form>
      )}

      {timelineError && <ErrorBanner message={timelineError} onRetry={loadTimeline} />}

      {/* Tab 1: Chronological Timeline */}
      {activeTab === "timeline" && (
        <section className="card overflow-hidden">
          {timelineLoading ? (
            <LoadingState label="Loading chronological timeline…" />
          ) : timeline.items.length === 0 ? (
            <div className="p-6">
              <EmptyState
                title="No resolved timeline events found"
                description="Parse and normalize evidence files (or adjust filters). Unresolved timestamps appear in their separate tab."
              />
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 bg-slate-950/60 uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="w-8 px-3 py-3" />
                      <th className="px-3 py-3">Ordering Time (UTC)</th>
                      <th className="px-3 py-3">Source</th>
                      <th className="px-3 py-3">Event Type</th>
                      <th className="px-3 py-3">Severity</th>
                      <th className="px-3 py-3">Src / Dst IP</th>
                      <th className="px-3 py-3">User / Host</th>
                      <th className="px-3 py-3">Message</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {timeline.items.map((ev) => {
                      const isExpanded = expandedEventId === ev.event_id;
                      const isCorrected = ev.timestamp_used === "corrected_timestamp_utc";
                      return (
                        <Fragment key={ev.event_id}>
                          <tr
                            onClick={() => setExpandedEventId(isExpanded ? null : ev.event_id)}
                            className="cursor-pointer hover:bg-slate-800/30"
                          >
                            <td className="px-3 py-2.5 text-slate-500">
                              <ChevronDownIcon
                                className={`h-4 w-4 transition-transform ${isExpanded ? "rotate-180" : ""}`}
                              />
                            </td>
                            <td className="px-3 py-2.5">
                              <p className="whitespace-nowrap font-mono text-cyan-300">
                                {ev.ordering_timestamp_utc}
                              </p>
                              <span
                                className={`text-[10px] ${
                                  isCorrected ? "text-amber-300" : "text-slate-500"
                                }`}
                              >
                                {isCorrected ? "corrected UTC" : "normalized UTC"}
                                {ev.clock_offset_seconds ? ` (${ev.clock_offset_seconds > 0 ? "+" : ""}${ev.clock_offset_seconds}s)` : ""}
                              </span>
                            </td>
                            <td className="px-3 py-2.5">
                              <p className="text-slate-200">{humanSourceType(ev.source_type)}</p>
                              <p className="truncate text-[10px] text-slate-500">{ev.original_filename}</p>
                            </td>
                            <td className="px-3 py-2.5 font-mono text-slate-200">{ev.event_type}</td>
                            <td className="px-3 py-2.5"><StatusBadge value={ev.severity} /></td>
                            <td className="px-3 py-2.5 font-mono text-slate-300">
                              {ev.source_ip || "—"}
                              {ev.destination_ip ? ` → ${ev.destination_ip}` : ""}
                            </td>
                            <td className="px-3 py-2.5 text-slate-400">
                              {ev.username || "—"} / {ev.hostname || "—"}
                            </td>
                            <td className="max-w-md truncate px-3 py-2.5 text-slate-300" title={ev.message}>
                              {ev.message}
                            </td>
                          </tr>
                          {isExpanded && (
                            <tr className="bg-slate-950/70">
                              <td colSpan={8} className="px-6 py-4 text-xs">
                                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                                  <div>
                                    <span className="text-slate-500">Event ID:</span>{" "}
                                    <span className="font-mono text-slate-200">{ev.event_id}</span>
                                  </div>
                                  <div>
                                    <span className="text-slate-500">Evidence ID:</span>{" "}
                                    <span className="font-mono text-cyan-300">{ev.evidence_id}</span>
                                  </div>
                                  <div>
                                    <span className="text-slate-500">Source Line:</span>{" "}
                                    <span className="font-mono text-slate-200">{ev.source_line_number}</span>
                                  </div>
                                  <div>
                                    <span className="text-slate-500">Parser:</span>{" "}
                                    <span className="font-mono text-slate-200">{ev.parser_name || "—"}</span>
                                  </div>
                                  <div>
                                    <span className="text-slate-500">Original Timestamp:</span>{" "}
                                    <span className="font-mono text-amber-200">{ev.original_timestamp || "—"}</span>
                                  </div>
                                  <div>
                                    <span className="text-slate-500">Timezone:</span>{" "}
                                    <span className="font-mono text-slate-200">{ev.timezone || "—"}</span>
                                  </div>
                                  <div>
                                    <span className="text-slate-500">Normalized UTC:</span>{" "}
                                    <span className="font-mono text-slate-200">{ev.normalized_timestamp_utc || "—"}</span>
                                  </div>
                                  <div>
                                    <span className="text-slate-500">Corrected UTC:</span>{" "}
                                    <span className="font-mono text-cyan-300">{ev.corrected_timestamp_utc || "—"}</span>
                                  </div>
                                </div>
                                <div className="mt-3">
                                  <p className="mb-1 text-slate-500">Raw Log Record:</p>
                                  <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-200">
                                    {ev.raw_record}
                                  </pre>
                                </div>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {timeline.total_pages > 1 && (
                <div className="flex items-center justify-between border-t border-slate-800 px-5 py-3 text-xs text-slate-400">
                  <span>
                    Page {timeline.page} of {timeline.total_pages} ({timeline.total} events)
                  </span>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      disabled={page <= 1}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                      className="btn-secondary px-2.5 py-1 text-xs"
                    >
                      Previous
                    </button>
                    <button
                      type="button"
                      disabled={page >= timeline.total_pages}
                      onClick={() => setPage((p) => p + 1)}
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
      )}

      {/* Tab 2: Unresolved Timestamps */}
      {activeTab === "unresolved" && (
        <section className="card overflow-hidden">
          <div className="border-b border-slate-800 px-5 py-3 text-xs text-slate-400">
            Events listed here lack a resolved UTC timestamp and are strictly excluded from chronological sorting.
          </div>
          {unresolvedLoading ? (
            <LoadingState label="Loading unresolved events…" />
          ) : unresolved.items.length === 0 ? (
            <div className="p-6">
              <EmptyState
                title="No unresolved timestamp events"
                description="All parsed events either have resolved UTC timestamps or no events have been parsed yet."
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-950/60 uppercase text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Evidence / Line</th>
                    <th className="px-4 py-3">Source</th>
                    <th className="px-4 py-3">Original Timestamp</th>
                    <th className="px-4 py-3">Code</th>
                    <th className="px-4 py-3">Reason</th>
                    <th className="px-4 py-3">Raw Record</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {unresolved.items.map((ev) => (
                    <tr key={ev.event_id} className="hover:bg-slate-800/30">
                      <td className="px-4 py-3 font-mono text-cyan-300">
                        {ev.evidence_id}:{ev.source_line_number}
                      </td>
                      <td className="px-4 py-3 text-slate-300">{humanSourceType(ev.source_type)}</td>
                      <td className="px-4 py-3 font-mono text-amber-300">{ev.original_timestamp || "—"}</td>
                      <td className="px-4 py-3"><StatusBadge value="normalization" label={ev.unresolved_code} /></td>
                      <td className="max-w-xs px-4 py-3 text-slate-300">{ev.unresolved_reason}</td>
                      <td className="max-w-sm truncate px-4 py-3 font-mono text-slate-400" title={ev.raw_record}>
                        {ev.raw_record}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* Tab 3: Cross-Source Correlations */}
      {activeTab === "correlations" && (
        <div className="space-y-4">
          <div className="card flex flex-wrap items-end gap-3 p-4">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Proximity Window (30–3600s)</label>
              <input
                type="number"
                min="30"
                max="3600"
                value={corrWindow}
                onChange={(e) => setCorrWindow(e.target.value)}
                className="input-field w-36 py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Shared IP Filter</label>
              <input
                value={corrIp}
                onChange={(e) => setCorrIp(e.target.value)}
                placeholder="192.168.1.50"
                className="input-field w-44 py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Rule Filter</label>
              <select
                value={corrRule}
                onChange={(e) => setCorrRule(e.target.value)}
                className="input-field w-52 py-1.5 text-xs"
              >
                <option value="">All rules</option>
                <option value="shared_source_ip">shared_source_ip</option>
                <option value="shared_ip_time_proximity">shared_ip_time_proximity</option>
                <option value="event_sequence_observation">event_sequence_observation</option>
              </select>
            </div>
            <button type="button" onClick={loadCorrelations} className="btn-primary py-1.5 text-xs">
              Run Correlation
            </button>
          </div>

          <div className="rounded-lg border border-amber-500/30 bg-amber-950/30 px-4 py-2.5 text-xs text-amber-200">
            Rule-based observations only — correlations and <code>match_strength</code> reflect deterministic matching criteria, not confirmed attacks or compromises.
          </div>

          {corrError && <ErrorBanner message={corrError} onRetry={loadCorrelations} />}
          {corrLoading ? (
            <LoadingState label="Computing deterministic correlations…" />
          ) : correlations.items.length === 0 ? (
            <EmptyState
              title="No cross-source correlations matched"
              description="Upload, parse, and normalize logs from at least two sources sharing an IP to see correlations."
            />
          ) : (
            <div className="space-y-3">
              {correlations.items.map((corr) => {
                const isOpen = expandedCorrId === corr.correlation_id;
                const detail = corrDetailMap[corr.correlation_id];
                return (
                  <div key={corr.correlation_id} className="card p-4">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="text-sm font-semibold text-white">{corr.title}</h3>
                          <StatusBadge value={corr.match_strength} label={`match: ${corr.match_strength}`} />
                        </div>
                        <p className="text-xs text-slate-300">{corr.explanation}</p>
                        <div className="flex flex-wrap gap-x-4 gap-y-1 pt-1 font-mono text-[11px] text-slate-400">
                          <span>Rule: {corr.rule_name}</span>
                          <span>IP: {corr.shared_ip || "—"}</span>
                          <span>Events: {corr.event_count}</span>
                          <span>Sources: {corr.source_types.join(", ")}</span>
                          <span>Window: {corr.time_window_seconds ? `${corr.time_window_seconds}s` : "none"}</span>
                        </div>
                        <p className="font-mono text-[11px] text-slate-500">
                          {corr.first_timestamp_utc || "unresolved"} → {corr.last_timestamp_utc || "unresolved"} · Evidence: {corr.related_evidence_ids.join(", ")}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleToggleCorrelation(corr.correlation_id)}
                        className="btn-secondary py-1 text-xs"
                      >
                        {isOpen ? "Hide Events" : "Inspect Events"}
                      </button>
                    </div>

                    {isOpen && (
                      <div className="mt-4 overflow-x-auto border-t border-slate-800 pt-3">
                        {!detail ? (
                          <LoadingState label="Loading underlying events…" />
                        ) : (
                          <table className="w-full text-left text-xs">
                            <thead className="text-slate-400">
                              <tr className="border-b border-slate-800">
                                <th className="px-2 py-1.5">Time (UTC)</th>
                                <th className="px-2 py-1.5">Source</th>
                                <th className="px-2 py-1.5">Event Type</th>
                                <th className="px-2 py-1.5">Line</th>
                                <th className="px-2 py-1.5">Raw Record</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800/70">
                              {detail.events.map((ev) => (
                                <tr key={ev.event_id}>
                                  <td className="px-2 py-1.5 font-mono text-cyan-300">
                                    {ev.ordering_timestamp_utc || "unresolved"}
                                  </td>
                                  <td className="px-2 py-1.5 text-slate-300">{ev.source_type}</td>
                                  <td className="px-2 py-1.5 font-mono text-slate-200">{ev.event_type}</td>
                                  <td className="px-2 py-1.5 font-mono text-slate-400">{ev.source_line_number}</td>
                                  <td className="px-2 py-1.5 font-mono text-slate-400">{ev.raw_record}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
