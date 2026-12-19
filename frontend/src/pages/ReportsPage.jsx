import { useCallback, useEffect, useState } from "react";
import { EmptyState, ErrorBanner, LoadingState } from "../components/FeedbackStates.jsx";
import { DownloadIcon, FileTextIcon } from "../components/Icons.jsx";
import { StatusBadge } from "../components/StatusBadge.jsx";
import { useToast } from "../components/ToastContext.jsx";
import { api } from "../services/api.js";
import { formatBytes, formatUtc, humanSourceType, shortHash } from "../utils/formatters.js";

export default function ReportsPage({ refreshKey }) {
  const { notify } = useToast();
  const [reports, setReports] = useState([]);
  const [runs, setRuns] = useState([]);
  const [evidenceItems, setEvidenceItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Generation form
  const [title, setTitle] = useState("");
  const [scenarioRunId, setScenarioRunId] = useState("");
  const [selectedEvidenceIds, setSelectedEvidenceIds] = useState([]);
  const [startUtc, setStartUtc] = useState("");
  const [endUtc, setEndUtc] = useState("");
  const [includeUnresolved, setIncludeUnresolved] = useState(true);
  const [timeWindowSeconds, setTimeWindowSeconds] = useState("300");
  const [investigatorLabel, setInvestigatorLabel] = useState("");
  const [investigatorNotes, setInvestigatorNotes] = useState("");
  const [generating, setGenerating] = useState(false);
  const [downloadingId, setDownloadingId] = useState(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [repList, runList, evRes] = await Promise.all([
        api.listReports(),
        api.listScenarioRuns(),
        api.listEvidence({ page: 1, page_size: 100 }),
      ]);
      setReports(repList);
      setRuns(runList);
      setEvidenceItems(evRes.items || []);
    } catch (err) {
      setError(err.message || "Failed to load reports data.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData, refreshKey]);

  const toggleEvidenceId = (eid) => {
    setSelectedEvidenceIds((prev) =>
      prev.includes(eid) ? prev.filter((id) => id !== eid) : [...prev, eid]
    );
  };

  const handleGenerate = async (e) => {
    e.preventDefault();
    setGenerating(true);
    try {
      const payload = {
        title: title.trim() || null,
        scenario_run_id: scenarioRunId || null,
        evidence_ids: selectedEvidenceIds.length > 0 ? selectedEvidenceIds : null,
        start_utc: startUtc.trim() || null,
        end_utc: endUtc.trim() || null,
        include_unresolved: includeUnresolved,
        time_window_seconds: Number(timeWindowSeconds || 300),
        investigator_label: investigatorLabel.trim() || null,
        investigator_notes: investigatorNotes.trim() || null,
      };
      const created = await api.generateReport(payload);
      notify(`Generated PDF report ${created.report_id}.`, "success");
      setTitle("");
      setInvestigatorNotes("");
      await loadData();
    } catch (err) {
      notify(err.message || "Report generation failed.", "error");
    } finally {
      setGenerating(false);
    }
  };

  const handleDownload = async (reportId) => {
    setDownloadingId(reportId);
    try {
      const blob = await api.downloadReportPdf(reportId);
      const blobUrl = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = blobUrl;
      anchor.download = `traceguard-${reportId}.pdf`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(blobUrl), 2000);
      notify(`Downloaded traceguard-${reportId}.pdf.`, "success");
    } catch (err) {
      notify(err.message || "Failed to download PDF report.", "error");
    } finally {
      setDownloadingId(null);
    }
  };

  if (loading && reports.length === 0 && runs.length === 0) {
    return <LoadingState label="Loading report generator and history…" />;
  }
  if (error) return <ErrorBanner message={error} onRetry={loadData} />;

  return (
    <div className="space-y-6">
      {/* Generate Report Form */}
      <form onSubmit={handleGenerate} className="card space-y-4 p-5">
        <div className="flex flex-wrap items-start justify-between gap-2 border-b border-slate-800 pb-3">
          <div>
            <h2 className="text-sm font-semibold text-white">Generate PDF Incident Report</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Builds a structured ReportLab PDF from live evidence, timeline, correlation, and gap-analytics records (includes NIST SP 800-86 reference).
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <div className="lg:col-span-2">
            <label className="mb-1 block text-xs text-slate-400">Report Title (optional)</label>
            <input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. Incident Timeline Review — Dec 19"
              className="input-field py-1.5 text-xs"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Scenario Run Scope (optional)</label>
            <select
              value={scenarioRunId}
              onChange={(e) => {
                setScenarioRunId(e.target.value);
                setSelectedEvidenceIds([]);
              }}
              className="input-field py-1.5 text-xs"
            >
              <option value="">All collected evidence (or select below)</option>
              {runs.map((r) => (
                <option key={r.run_id} value={r.run_id}>
                  {r.run_id} — {r.scenario_name} ({r.status})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="mb-1 block text-xs text-slate-400">Start UTC Filter (optional)</label>
            <input
              value={startUtc}
              onChange={(e) => setStartUtc(e.target.value)}
              placeholder="2026-12-19T10:00:00Z"
              className="input-field py-1.5 text-xs"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">End UTC Filter (optional)</label>
            <input
              value={endUtc}
              onChange={(e) => setEndUtc(e.target.value)}
              placeholder="2026-12-19T12:00:00Z"
              className="input-field py-1.5 text-xs"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Correlation Window (30–3600s)</label>
            <input
              type="number"
              min="30"
              max="3600"
              value={timeWindowSeconds}
              onChange={(e) => setTimeWindowSeconds(e.target.value)}
              className="input-field py-1.5 text-xs"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Investigator Name / Label (optional)</label>
            <input
              value={investigatorLabel}
              onChange={(e) => setInvestigatorLabel(e.target.value)}
              placeholder="e.g. Incident Responder A"
              className="input-field py-1.5 text-xs"
            />
          </div>
          <div className="flex items-end pb-1.5 sm:col-span-2">
            <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={includeUnresolved}
                onChange={(e) => setIncludeUnresolved(e.target.checked)}
                className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-cyan-500"
              />
              <span>Include separate Unresolved Timestamps section in PDF</span>
            </label>
          </div>
        </div>

        {/* Optional Evidence Selector */}
        {!scenarioRunId && evidenceItems.length > 0 && (
          <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/50 p-3">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-slate-300">
                Select Specific Evidence Files (optional — leave unchecked for all)
              </span>
              {selectedEvidenceIds.length > 0 && (
                <button
                  type="button"
                  onClick={() => setSelectedEvidenceIds([])}
                  className="text-cyan-400 hover:text-cyan-300"
                >
                  Clear selection ({selectedEvidenceIds.length})
                </button>
              )}
            </div>
            <div className="grid max-h-40 grid-cols-1 gap-1.5 overflow-y-auto sm:grid-cols-2 lg:grid-cols-3">
              {evidenceItems.map((ev) => (
                <label
                  key={ev.evidence_id}
                  className="flex cursor-pointer items-center gap-2 rounded border border-slate-800/80 bg-slate-900/60 px-2.5 py-1.5 text-xs hover:border-slate-700"
                >
                  <input
                    type="checkbox"
                    checked={selectedEvidenceIds.includes(ev.evidence_id)}
                    onChange={() => toggleEvidenceId(ev.evidence_id)}
                    className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 text-cyan-500"
                  />
                  <span className="truncate text-slate-200">{ev.original_filename}</span>
                  <span className="ml-auto shrink-0 text-[10px] text-slate-500">
                    {humanSourceType(ev.source_type)}
                  </span>
                </label>
              ))}
            </div>
          </div>
        )}

        <div>
          <label className="mb-1 block text-xs text-slate-400">
            Investigator Notes (explicitly labeled as human-authored in PDF)
          </label>
          <textarea
            rows={3}
            value={investigatorNotes}
            onChange={(e) => setInvestigatorNotes(e.target.value)}
            placeholder="Optional context, observations, or caveats authored by the investigator…"
            className="input-field py-2 text-xs"
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 pt-3">
          <p className="text-[11px] text-slate-500">
            Original evidence files and baseline SHA-256 hashes are never modified during report generation.
          </p>
          <button type="submit" disabled={generating} className="btn-primary text-xs">
            <FileTextIcon className="h-4 w-4" />
            <span>{generating ? "Generating PDF…" : "Generate PDF Report"}</span>
          </button>
        </div>
      </form>

      {/* Report History Table */}
      <section className="card overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-4">
          <h2 className="text-sm font-semibold text-white">Generated Reports ({reports.length})</h2>
          <p className="text-xs text-slate-400">Stored securely under unique report IDs with PDF SHA-256 fingerprints.</p>
        </div>

        {reports.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No reports generated yet"
              description="Use the form above to build a PDF incident report from real TraceGuard evidence and timeline data."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/60 uppercase text-slate-400">
                <tr>
                  <th className="px-4 py-3">Report ID</th>
                  <th className="px-4 py-3">Title / Scope</th>
                  <th className="px-4 py-3">Contents</th>
                  <th className="px-4 py-3">PDF Size</th>
                  <th className="px-4 py-3">PDF SHA-256</th>
                  <th className="px-4 py-3">Generated (UTC)</th>
                  <th className="px-4 py-3 text-right">Download</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {reports.map((rpt) => (
                  <tr key={rpt.report_id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-mono text-cyan-300">{rpt.report_id}</td>
                    <td className="px-4 py-3">
                      <p className="font-medium text-slate-100">{rpt.title}</p>
                      <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[10px] text-slate-500">
                        <StatusBadge value={rpt.status} />
                        {rpt.scenario_run_id && <span className="font-mono">{rpt.scenario_run_id}</span>}
                        {rpt.investigator_label && <span>by {rpt.investigator_label}</span>}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {rpt.evidence_count} ev · {rpt.event_count} events · {rpt.correlation_count} corr
                      <p className="text-[10px] text-slate-500">
                        {rpt.parsing_gap_count} p-gaps · {rpt.normalization_gap_count} n-gaps · {rpt.unresolved_count} unres
                      </p>
                    </td>
                    <td className="px-4 py-3 text-slate-400">{formatBytes(rpt.file_size_bytes)}</td>
                    <td className="px-4 py-3 font-mono text-slate-400" title={rpt.pdf_sha256}>
                      {shortHash(rpt.pdf_sha256, 8)}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400">{formatUtc(rpt.generated_at_utc)}</td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        disabled={downloadingId === rpt.report_id}
                        onClick={() => handleDownload(rpt.report_id)}
                        className="btn-secondary px-2.5 py-1 text-xs"
                      >
                        <DownloadIcon className="h-3.5 w-3.5" />
                        <span>{downloadingId === rpt.report_id ? "Downloading…" : "PDF"}</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
