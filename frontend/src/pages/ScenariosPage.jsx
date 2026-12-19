import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ConfirmDialog, EmptyState, ErrorBanner, LoadingState } from "../components/FeedbackStates.jsx";
import { StatusBadge } from "../components/StatusBadge.jsx";
import { useToast } from "../components/ToastContext.jsx";
import { api } from "../services/api.js";
import { formatUtc, humanSourceType, shortHash } from "../utils/formatters.js";

export default function ScenariosPage({ refreshKey }) {
  const { notify } = useToast();
  const [scenarios, setScenarios] = useState([]);
  const [runs, setRuns] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const [selectedScenarioId, setSelectedScenarioId] = useState(null);
  const [scenarioDetail, setScenarioDetail] = useState(null);
  const [preparingId, setPreparingId] = useState(null);
  const [confirmRunScenarioId, setConfirmRunScenarioId] = useState(null);

  const [selectedRunId, setSelectedRunId] = useState(null);
  const [runResults, setRunResults] = useState(null);
  const [resultsLoading, setResultsLoading] = useState(false);

  const loadBase = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [cat, runList] = await Promise.all([
        api.listScenarios(),
        api.listScenarioRuns(),
      ]);
      setScenarios(cat);
      setRuns(runList);
      if (!selectedScenarioId && cat.length > 0) {
        setSelectedScenarioId(cat[0].scenario_id);
      }
    } catch (err) {
      setError(err.message || "Failed to load scenarios.");
    } finally {
      setLoading(false);
    }
  }, [selectedScenarioId]);

  useEffect(() => {
    loadBase();
  }, [loadBase, refreshKey]);

  useEffect(() => {
    if (!selectedScenarioId) return;
    let active = true;
    api
      .getScenario(selectedScenarioId)
      .then((d) => {
        if (active) setScenarioDetail(d);
      })
      .catch((err) => notify(err.message || "Failed to load scenario details.", "error"));
    return () => {
      active = false;
    };
  }, [selectedScenarioId, notify]);

  const loadRunResults = useCallback(
    async (runId) => {
      setSelectedRunId(runId);
      setResultsLoading(true);
      try {
        const res = await api.getScenarioRunResults(runId);
        setRunResults(res);
      } catch (err) {
        notify(err.message || "Failed to load run validation results.", "error");
      } finally {
        setResultsLoading(false);
      }
    },
    [notify]
  );

  const requestPrepare = (scenarioId) => {
    if (preparingId) return;
    const alreadyRan = runs.some((r) => r.scenario_id === scenarioId);
    if (alreadyRan) {
      setConfirmRunScenarioId(scenarioId);
    } else {
      handlePrepare(scenarioId);
    }
  };

  const handlePrepare = async (scenarioId) => {
    if (preparingId) return;
    setPreparingId(scenarioId);
    try {
      const run = await api.prepareScenario(scenarioId);
      notify(`Scenario run ${run.run_id} completed: ${run.status}`, "success");
      const updatedRuns = await api.listScenarioRuns();
      setRuns(updatedRuns);
      await loadRunResults(run.run_id);
    } catch (err) {
      notify(err.message || "Scenario execution failed.", "error");
    } finally {
      setPreparingId(null);
    }
  };

  const handleVerifyRunEvidence = async (evidenceId) => {
    try {
      const res = await api.verifyEvidence(evidenceId);
      notify(`${evidenceId}: ${res.status}`, res.status === "VERIFIED" ? "success" : "error");
      if (selectedRunId) await loadRunResults(selectedRunId);
    } catch (err) {
      notify(err.message || "Integrity verification failed.", "error");
    }
  };

  if (loading && scenarios.length === 0) return <LoadingState label="Loading scenario catalogue…" />;
  if (error) return <ErrorBanner message={error} onRetry={loadBase} />;

  return (
    <div className="space-y-6">
      {/* Catalogue Cards */}
      <section className="grid grid-cols-1 gap-4 md:grid-cols-3">
        {scenarios.map((s) => {
          const isSelected = selectedScenarioId === s.scenario_id;
          return (
            <div
              key={s.scenario_id}
              className={`card flex flex-col justify-between p-5 transition-colors ${
                isSelected ? "border-cyan-500/50 bg-slate-900" : "hover:border-slate-700"
              }`}
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs text-cyan-300">{s.scenario_id}</span>
                  <StatusBadge value={s.difficulty} />
                </div>
                <h2 className="mt-2 text-base font-semibold text-white">{s.name}</h2>
                <p className="mt-2 text-xs leading-relaxed text-slate-400">{s.short_description}</p>
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {s.source_types.map((st) => (
                    <span
                      key={st}
                      className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300"
                    >
                      {humanSourceType(st)}
                    </span>
                  ))}
                </div>
              </div>

              <div className="mt-4 flex gap-2 border-t border-slate-800 pt-3">
                <button
                  type="button"
                  onClick={() => setSelectedScenarioId(s.scenario_id)}
                  className="btn-secondary flex-1 py-1.5 text-xs"
                >
                  Details
                </button>
                <button
                  type="button"
                  disabled={!!preparingId}
                  onClick={() => requestPrepare(s.scenario_id)}
                  className="btn-primary flex-1 py-1.5 text-xs"
                >
                  {preparingId === s.scenario_id ? "Running…" : "Prepare & Run"}
                </button>
              </div>
            </div>
          );
        })}
      </section>

      {/* Scenario Detail Panel */}
      {scenarioDetail && (
        <section className="card space-y-4 p-5">
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-3">
            <div>
              <h2 className="text-base font-semibold text-white">{scenarioDetail.name}</h2>
              <p className="mt-1 text-xs text-slate-400">{scenarioDetail.disclaimer}</p>
            </div>
            <button
              type="button"
              disabled={!!preparingId}
              onClick={() => requestPrepare(scenarioDetail.scenario_id)}
              className="btn-primary text-xs"
            >
              {preparingId === scenarioDetail.scenario_id
                ? "Executing Pipeline…"
                : `Run ${scenarioDetail.scenario_id}`}
            </button>
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <div className="space-y-3 text-xs">
              <div>
                <h3 className="font-semibold uppercase tracking-wider text-slate-400">
                  Investigation Objectives
                </h3>
                <ul className="mt-2 list-disc space-y-1 pl-4 text-slate-300">
                  {scenarioDetail.objectives.map((obj) => (
                    <li key={obj}>{obj}</li>
                  ))}
                </ul>
              </div>
              <div>
                <h3 className="font-semibold uppercase tracking-wider text-slate-400">
                  Expected Observations
                </h3>
                <ul className="mt-2 list-disc space-y-1 pl-4 text-slate-300">
                  {scenarioDetail.expected_observations.map((obs) => (
                    <li key={obs}>{obs}</li>
                  ))}
                </ul>
              </div>
            </div>

            <div className="space-y-3 text-xs">
              <h3 className="font-semibold uppercase tracking-wider text-slate-400">
                Synthetic Evidence Files &amp; Normalization Config
              </h3>
              <div className="space-y-2">
                {scenarioDetail.evidence_files.map((ef) => (
                  <div
                    key={ef.filename}
                    className="rounded-lg border border-slate-800 bg-slate-950/50 p-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-medium text-cyan-300">{ef.filename}</span>
                      <span className="text-slate-400">{humanSourceType(ef.source_type)}</span>
                    </div>
                    <p className="mt-1 text-slate-400">{ef.description}</p>
                    <p className="mt-1 font-mono text-[11px] text-slate-500">
                      tz={ef.timezone || "embedded"} · year={ef.reference_year ?? "embedded"} · offset={ef.clock_offset_seconds}s
                    </p>
                  </div>
                ))}
              </div>
              <p className="text-[11px] text-slate-500">
                Expected parsing gaps: {scenarioDetail.expected_parsing_gaps_count} · Rules:{" "}
                {scenarioDetail.expected_correlation_rules.join(", ")}
              </p>
            </div>
          </div>
        </section>
      )}

      {/* Scenario Runs Table */}
      <section className="card overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-4">
          <h2 className="text-sm font-semibold text-white">Scenario Execution Runs ({runs.length})</h2>
          <p className="text-xs text-slate-400">
            Each run executes through real evidence collection, SHA-256 hashing, parsing, normalization, and validation.
          </p>
        </div>
        {runs.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No scenario runs yet"
              description="Click 'Prepare & Run' on any scenario above to execute a reproducible investigation."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/60 uppercase text-slate-400">
                <tr>
                  <th className="px-4 py-3">Run ID</th>
                  <th className="px-4 py-3">Scenario</th>
                  <th className="px-4 py-3">Validation Status</th>
                  <th className="px-4 py-3">Evidence Files</th>
                  <th className="px-4 py-3">Created (UTC)</th>
                  <th className="px-4 py-3 text-right">Results</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {runs.map((run) => (
                  <tr
                    key={run.run_id}
                    className={selectedRunId === run.run_id ? "bg-cyan-500/10" : "hover:bg-slate-800/30"}
                  >
                    <td className="px-4 py-3 font-mono text-cyan-300">{run.run_id}</td>
                    <td className="px-4 py-3 text-slate-200">{run.scenario_name}</td>
                    <td className="px-4 py-3"><StatusBadge value={run.status} /></td>
                    <td className="px-4 py-3 text-slate-400">{run.evidence_ids.length}</td>
                    <td className="px-4 py-3 font-mono text-slate-400">{formatUtc(run.created_at_utc)}</td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => loadRunResults(run.run_id)}
                        className="btn-secondary px-2.5 py-1 text-xs"
                      >
                        Inspect Results
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Run Validation Results */}
      {selectedRunId && (
        <section className="card space-y-5 p-5">
          {resultsLoading || !runResults ? (
            <LoadingState label="Evaluating ground-truth validation results…" />
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
                <div>
                  <div className="flex items-center gap-2.5">
                    <h2 className="text-base font-semibold text-white">
                      Validation Report · <span className="font-mono text-cyan-300">{runResults.run_id}</span>
                    </h2>
                    <StatusBadge value={runResults.validation_status} />
                  </div>
                  <p className="mt-1 text-xs text-slate-400">
                    Range: {runResults.earliest_resolved_timestamp_utc || "—"} →{" "}
                    {runResults.latest_resolved_timestamp_utc || "—"} · Parsing gaps:{" "}
                    {runResults.actual_parsing_gaps_count}/{runResults.expected_parsing_gaps_count}{" "}
                    (unexpected: {runResults.unexpected_parsing_gaps_count}) · Unresolved TS:{" "}
                    {runResults.unresolved_timestamps_count}
                  </p>
                </div>
                <div className="flex gap-2">
                  <Link to="/timeline" className="btn-secondary text-xs">
                    Open Timeline →
                  </Link>
                  <Link to="/evidence" className="btn-secondary text-xs">
                    Open Evidence →
                  </Link>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
                {/* Expected vs Actual Events */}
                <div className="space-y-2 text-xs">
                  <h3 className="font-semibold uppercase tracking-wider text-slate-400">
                    Expected Events ({runResults.expected_events_found.length}/
                    {runResults.expected_events_found.length + runResults.expected_events_missing.length})
                  </h3>
                  <div className="space-y-1.5">
                    {[...runResults.expected_events_found, ...runResults.expected_events_missing].map(
                      (ev) => (
                        <div
                          key={`${ev.source_type}-${ev.source_line_number}-${ev.label}`}
                          className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2"
                        >
                          <div>
                            <p className="text-slate-200">{ev.label}</p>
                            <p className="font-mono text-[10px] text-slate-500">
                              {ev.source_type} line {ev.source_line_number} · {ev.event_type}
                            </p>
                          </div>
                          <StatusBadge value={ev.found ? "PASS" : "MISSING"} label={ev.found ? "FOUND" : "MISSING"} />
                        </div>
                      )
                    )}
                  </div>
                </div>

                {/* Correlations, Timestamps & Integrity */}
                <div className="space-y-4 text-xs">
                  <div>
                    <h3 className="mb-2 font-semibold uppercase tracking-wider text-slate-400">
                      Correlation Checks
                    </h3>
                    <div className="space-y-1.5">
                      {[
                        ...runResults.expected_correlations_found,
                        ...runResults.expected_correlations_missing,
                      ].map((c) => (
                        <div
                          key={`${c.rule_name}-${c.shared_ip}`}
                          className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2"
                        >
                          <div>
                            <p className="font-mono text-slate-200">{c.rule_name}</p>
                            <p className="font-mono text-[10px] text-slate-500">IP: {c.shared_ip}</p>
                          </div>
                          <StatusBadge value={c.found ? "PASS" : "MISSING"} label={c.found ? "MATCHED" : "MISSING"} />
                        </div>
                      ))}
                    </div>
                  </div>

                  <div>
                    <h3 className="mb-2 font-semibold uppercase tracking-wider text-slate-400">
                      Timestamp Checks
                    </h3>
                    <div className="space-y-1.5">
                      {runResults.timestamp_checks.map((tc) => (
                        <div
                          key={tc.label}
                          className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2"
                        >
                          <div>
                            <p className="text-slate-200">{tc.label}</p>
                            <p className="font-mono text-[10px] text-slate-500">{tc.detail}</p>
                          </div>
                          <StatusBadge value={tc.passed ? "PASS" : "NEEDS REVIEW"} />
                        </div>
                      ))}
                    </div>
                  </div>

                  <div>
                    <h3 className="mb-2 font-semibold uppercase tracking-wider text-slate-400">
                      SHA-256 Evidence Integrity
                    </h3>
                    <div className="space-y-1.5">
                      {runResults.integrity_checks.map((ic) => (
                        <div
                          key={ic.evidence_id}
                          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2"
                        >
                          <div>
                            <p className="text-slate-200">{ic.original_filename}</p>
                            <p className="font-mono text-[10px] text-slate-500">
                              {ic.evidence_id} · {shortHash(ic.sha256_hash, 10)}
                            </p>
                          </div>
                          <div className="flex items-center gap-2">
                            <StatusBadge value={ic.integrity_status} />
                            <button
                              type="button"
                              onClick={() => handleVerifyRunEvidence(ic.evidence_id)}
                              className="btn-secondary px-2 py-1 text-[11px]"
                            >
                              Re-verify
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
              <p className="text-[11px] text-slate-500">{runResults.disclaimer}</p>
            </>
          )}
        </section>
      )}

      <ConfirmDialog
        open={!!confirmRunScenarioId}
        title="Run scenario again?"
        message={`A previous run for '${confirmRunScenarioId}' already exists. Executing again will create a new isolated run ID and preserve new immutable copies of its synthetic evidence files without overwriting earlier runs.`}
        confirmLabel="Run Again"
        onCancel={() => setConfirmRunScenarioId(null)}
        onConfirm={() => {
          const sid = confirmRunScenarioId;
          setConfirmRunScenarioId(null);
          if (sid) handlePrepare(sid);
        }}
      />
    </div>
  );
}
