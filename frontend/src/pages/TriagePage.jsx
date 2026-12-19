import { useCallback, useEffect, useState } from "react";
import { EmptyState, ErrorBanner, LoadingState } from "../components/FeedbackStates.jsx";
import { StatusBadge } from "../components/StatusBadge.jsx";
import { useToast } from "../components/ToastContext.jsx";
import { api } from "../services/api.js";
import { formatPct, formatSeconds, formatUtc } from "../utils/formatters.js";

export default function TriagePage({ refreshKey }) {
  const { notify } = useToast();
  const [tasks, setTasks] = useState([]);
  const [runs, setRuns] = useState([]);
  const [comparisons, setComparisons] = useState([]);
  const [measurements, setMeasurements] = useState([]);
  const [includeTestData, setIncludeTestData] = useState(false);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Submission form state
  const [taskId, setTaskId] = useState("task_scenario_1");
  const [mode, setMode] = useState("manual");
  const [scenarioRunId, setScenarioRunId] = useState("");
  const [investigatorLabel, setInvestigatorLabel] = useState("");
  const [startedAt, setStartedAt] = useState("");
  const [completedAt, setCompletedAt] = useState("");
  const [answers, setAnswers] = useState({});
  const [isTestData, setIsTestData] = useState(false);
  const [notes, setNotes] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [taskList, compList, measList, runList] = await Promise.all([
        api.getTriageTasks(),
        api.getTriageComparison({ include_test_data: includeTestData }),
        api.getTriageMeasurements({ include_test_data: includeTestData }),
        api.listScenarioRuns(),
      ]);
      setTasks(taskList);
      setComparisons(compList);
      setMeasurements(measList);
      setRuns(runList);
    } catch (err) {
      setError(err.message || "Failed to load triage evaluation data.");
    } finally {
      setLoading(false);
    }
  }, [includeTestData]);

  useEffect(() => {
    loadData();
  }, [loadData, refreshKey]);

  const activeTask = tasks.find((t) => t.task_id === taskId) || tasks[0];
  const matchingRuns = runs.filter((r) => activeTask && r.scenario_id === activeTask.scenario_id);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!activeTask) return;
    setSubmitting(true);
    try {
      const payload = {
        task_id: activeTask.task_id,
        scenario_id: activeTask.scenario_id,
        measurement_mode: mode,
        investigator_label: investigatorLabel.trim() || "anonymous",
        scenario_run_id: mode === "assisted" ? scenarioRunId || null : null,
        started_at_utc: startedAt.trim(),
        completed_at_utc: completedAt.trim(),
        answers,
        is_test_data: isTestData,
        notes: notes.trim() || null,
      };
      const saved = await api.submitTriageMeasurement(payload);
      notify(
        `Recorded ${saved.measurement_mode} measurement (${saved.elapsed_seconds}s, ${formatPct(saved.investigation_accuracy)} accuracy).`,
        "success"
      );
      setAnswers({});
      setNotes("");
      await loadData();
    } catch (err) {
      notify(err.message || "Failed to record measurement.", "error");
    } finally {
      setSubmitting(false);
    }
  };

  if (loading && tasks.length === 0) return <LoadingState label="Loading triage evaluation…" />;
  if (error) return <ErrorBanner message={error} onRetry={loadData} />;

  return (
    <div className="space-y-6">
      {/* Honesty / Filter Bar */}
      <div className="card flex flex-wrap items-center justify-between gap-3 px-5 py-3">
        <p className="text-xs text-slate-300">
          By default, comparisons display <strong className="text-white">real human measurements only</strong> (
          <code className="text-cyan-300">include_test_data=false</code>).
        </p>
        <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
          <input
            type="checkbox"
            checked={includeTestData}
            onChange={(e) => setIncludeTestData(e.target.checked)}
            className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-cyan-500 focus:ring-cyan-500"
          />
          <span>Include synthetic test-data measurements</span>
        </label>
      </div>

      {includeTestData && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/40 px-4 py-2.5 text-xs text-amber-200">
          Warning: Synthetic test measurements are currently included below. Do not present test entries as actual human investigation performance.
        </div>
      )}

      {/* Comparison Cards */}
      <section className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {comparisons.map((cmp) => (
          <div key={cmp.task_id} className="card space-y-3 p-5">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="font-mono text-xs text-cyan-300">{cmp.task_id}</p>
                <h2 className="mt-1 text-sm font-semibold text-white">{cmp.scenario_name}</h2>
              </div>
              <StatusBadge value={cmp.comparison_status} />
            </div>

            <dl className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <dt className="text-slate-500">Manual Avg (n={cmp.manual_sample_size})</dt>
                <dd className="mt-0.5 font-mono text-slate-200">{formatSeconds(cmp.manual_avg_seconds)}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Assisted Avg (n={cmp.assisted_sample_size})</dt>
                <dd className="mt-0.5 font-mono text-cyan-300">{formatSeconds(cmp.assisted_avg_seconds)}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Time Saved</dt>
                <dd
                  className={`mt-0.5 font-mono font-semibold ${
                    cmp.time_saved_seconds === null
                      ? "text-slate-400"
                      : cmp.time_saved_seconds < 0
                      ? "text-rose-300"
                      : "text-emerald-300"
                  }`}
                >
                  {cmp.time_saved_seconds === null
                    ? "N/A"
                    : `${formatSeconds(cmp.time_saved_seconds)} (${formatPct(cmp.time_saved_percentage)})`}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Accuracy (M / A)</dt>
                <dd className="mt-0.5 font-mono text-slate-200">
                  {formatPct(cmp.manual_avg_accuracy)} / {formatPct(cmp.assisted_avg_accuracy)}
                </dd>
              </div>
            </dl>
            <p className="border-t border-slate-800 pt-2 text-[11px] text-slate-400">{cmp.note}</p>
          </div>
        ))}
      </section>

      {/* Submission Form + Task Instructions */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-5">
        <form onSubmit={handleSubmit} className="card space-y-4 p-5 lg:col-span-3">
          <h2 className="text-sm font-semibold text-white">Record Triage Measurement</h2>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Investigation Task</label>
              <select
                value={taskId}
                onChange={(e) => {
                  setTaskId(e.target.value);
                  setAnswers({});
                  setScenarioRunId("");
                }}
                className="input-field py-1.5 text-xs"
              >
                {tasks.map((t) => (
                  <option key={t.task_id} value={t.task_id}>
                    {t.task_id} — {t.scenario_name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Workflow Mode</label>
              <select
                value={mode}
                onChange={(e) => setMode(e.target.value)}
                className="input-field py-1.5 text-xs"
              >
                <option value="manual">Manual baseline (raw logs only)</option>
                <option value="assisted">TraceGuard-assisted</option>
              </select>
            </div>

            {mode === "assisted" && (
              <div className="sm:col-span-2">
                <label className="mb-1 block text-xs text-slate-400">Scenario Run ID (required for assisted)</label>
                <select
                  value={scenarioRunId}
                  onChange={(e) => setScenarioRunId(e.target.value)}
                  className="input-field py-1.5 text-xs"
                  required
                >
                  <option value="">Select a prepared run for {activeTask?.scenario_id}…</option>
                  {matchingRuns.map((r) => (
                    <option key={r.run_id} value={r.run_id}>
                      {r.run_id} ({r.status})
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div>
              <label className="mb-1 block text-xs text-slate-400">Started At (ISO-8601 UTC)</label>
              <input
                value={startedAt}
                onChange={(e) => setStartedAt(e.target.value)}
                placeholder="2026-12-19T10:00:00Z"
                className="input-field py-1.5 text-xs"
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Completed At (ISO-8601 UTC)</label>
              <input
                value={completedAt}
                onChange={(e) => setCompletedAt(e.target.value)}
                placeholder="2026-12-19T10:05:00Z"
                className="input-field py-1.5 text-xs"
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Investigator Label</label>
              <input
                value={investigatorLabel}
                onChange={(e) => setInvestigatorLabel(e.target.value)}
                placeholder="anonymous"
                className="input-field py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Notes (optional)</label>
              <input
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Conditions, tooling, observations"
                className="input-field py-1.5 text-xs"
              />
            </div>
          </div>

          {activeTask && (
            <div className="space-y-2.5 border-t border-slate-800 pt-3">
              <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Task Questions
              </p>
              {activeTask.questions.map((q) => (
                <div key={q.question_id}>
                  <label className="mb-1 block text-xs text-slate-300">{q.prompt}</label>
                  <input
                    value={answers[q.question_id] || ""}
                    onChange={(e) => setAnswers({ ...answers, [q.question_id]: e.target.value })}
                    placeholder="Enter answer…"
                    className="input-field py-1.5 text-xs"
                  />
                </div>
              ))}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 pt-3">
            <label className="flex cursor-pointer items-center gap-2 text-xs text-amber-200">
              <input
                type="checkbox"
                checked={isTestData}
                onChange={(e) => setIsTestData(e.target.checked)}
                className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-amber-500"
              />
              <span>Mark as synthetic test data (not a real human measurement)</span>
            </label>
            <button type="submit" disabled={submitting} className="btn-primary text-xs">
              {submitting ? "Submitting…" : "Submit Measurement"}
            </button>
          </div>
        </form>

        {/* Task Guide */}
        {activeTask && (
          <div className="card space-y-3 p-5 text-xs lg:col-span-2">
            <h2 className="text-sm font-semibold text-white">Task Procedure Guide</h2>
            <p className="text-slate-300">{activeTask.description}</p>
            <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
              <p className="font-semibold text-slate-200">Manual Baseline Procedure</p>
              <p className="mt-1 text-slate-400">{activeTask.manual_procedure_note}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
              <p className="font-semibold text-slate-200">TraceGuard-Assisted Procedure</p>
              <p className="mt-1 text-slate-400">
                Prepare the scenario on the Scenarios page to get a Run ID, investigate using the Timeline and Correlation tabs, and record your actual start/completion wall-clock timestamps.
              </p>
            </div>
            <p className="text-slate-500">
              Required evidence: {activeTask.required_evidence.join(", ")}
            </p>
            <p className="text-slate-500">Scoring: {activeTask.scoring_criteria}</p>
          </div>
        )}
      </section>

      {/* Measurements History */}
      <section className="card overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-4">
          <h2 className="text-sm font-semibold text-white">Recorded Measurements ({measurements.length})</h2>
        </div>
        {measurements.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No measurements recorded"
              description={
                includeTestData
                  ? "No human or synthetic test measurements exist yet."
                  : "No real human measurements have been submitted yet. Toggle 'Include synthetic test-data measurements' to inspect test entries."
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/60 uppercase text-slate-400">
                <tr>
                  <th className="px-4 py-3">Task</th>
                  <th className="px-4 py-3">Mode</th>
                  <th className="px-4 py-3">Data Origin</th>
                  <th className="px-4 py-3">Investigator</th>
                  <th className="px-4 py-3">Elapsed</th>
                  <th className="px-4 py-3">Score</th>
                  <th className="px-4 py-3">Accuracy</th>
                  <th className="px-4 py-3">Recorded (UTC)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {measurements.map((m) => (
                  <tr key={m.measurement_id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-mono text-cyan-300">{m.task_id}</td>
                    <td className="px-4 py-3 text-slate-200">{m.measurement_mode}</td>
                    <td className="px-4 py-3">
                      <StatusBadge
                        value={m.is_test_data ? "warning" : "PASS"}
                        label={m.is_test_data ? "TEST DATA" : "HUMAN"}
                      />
                    </td>
                    <td className="px-4 py-3 text-slate-300">{m.investigator_label}</td>
                    <td className="px-4 py-3 font-mono text-slate-200">{formatSeconds(m.elapsed_seconds)}</td>
                    <td className="px-4 py-3 text-slate-300">
                      {m.correct_answers}/{m.total_scored_answers} ({m.missed_observations} missed)
                    </td>
                    <td className="px-4 py-3 text-emerald-300">{formatPct(m.investigation_accuracy)}</td>
                    <td className="px-4 py-3 font-mono text-slate-400">{formatUtc(m.measured_at_utc)}</td>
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
