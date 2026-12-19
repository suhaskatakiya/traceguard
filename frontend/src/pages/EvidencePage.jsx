import { useCallback, useEffect, useRef, useState } from "react";
import { ConfirmDialog, EmptyState, ErrorBanner, LoadingState } from "../components/FeedbackStates.jsx";
import { CopyIcon, SearchIcon, UploadIcon } from "../components/Icons.jsx";
import { StatusBadge } from "../components/StatusBadge.jsx";
import { useToast } from "../components/ToastContext.jsx";
import { api } from "../services/api.js";
import {
  COMMON_TIMEZONES,
  formatBytes,
  formatUtc,
  humanSourceType,
  shortHash,
} from "../utils/formatters.js";

const ACCEPTED_EXTS = ".log,.txt,.json";
const MAX_UPLOAD_MB = 20;

export default function EvidencePage({ refreshKey }) {
  const { notify } = useToast();
  const fileInputRef = useRef(null);

  // List state
  const [evidenceList, setEvidenceList] = useState({ items: [], total: 0, page: 1, page_size: 15, total_pages: 0 });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [search, setSearch] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [page, setPage] = useState(1);

  // Upload state
  const [dragActive, setDragActive] = useState(false);
  const [selectedFile, setSelectedFile] = useState(null);
  const [uploadSourceType, setUploadSourceType] = useState("auto");
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [lastUploaded, setLastUploaded] = useState(null);

  // Detail state
  const [selectedId, setSelectedId] = useState(null);
  const [detailTab, setDetailTab] = useState("overview");
  const [detail, setDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [actionBusy, setActionBusy] = useState(null);
  const [confirmReparseOpen, setConfirmReparseOpen] = useState(false);

  // Normalization config form
  const [normForm, setNormForm] = useState({
    timezone: "Asia/Kolkata",
    reference_year: "2026",
    clock_offset_seconds: "0",
    dst_fold: "",
    description: "",
  });

  const loadList = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.listEvidence({
        search: search.trim() || undefined,
        source_type: sourceFilter || undefined,
        page,
        page_size: 15,
      });
      setEvidenceList(data);
    } catch (err) {
      setError(err.message || "Failed to load evidence records.");
    } finally {
      setLoading(false);
    }
  }, [search, sourceFilter, page]);

  useEffect(() => {
    loadList();
  }, [loadList, refreshKey]);

  const loadDetail = useCallback(async (evidenceId) => {
    if (!evidenceId) return;
    setDetailLoading(true);
    try {
      const [meta, normStatus, custody, events, gaps, normEvents] = await Promise.all([
        api.getEvidence(evidenceId),
        api.getNormalizationStatus(evidenceId),
        api.getEvidenceCustody(evidenceId),
        api.getParsedEvents(evidenceId, { page: 1, page_size: 50 }),
        api.getParsingGaps(evidenceId, { page: 1, page_size: 50 }),
        api.getNormalizedEvents(evidenceId, { page: 1, page_size: 50 }),
      ]);
      setDetail({ meta, normStatus, custody, events, gaps, normEvents });
      setNormForm({
        timezone: normStatus.configured_timezone || "Asia/Kolkata",
        reference_year: normStatus.reference_year ? String(normStatus.reference_year) : "2026",
        clock_offset_seconds: String(normStatus.clock_offset_seconds ?? 0),
        dst_fold:
          normStatus.dst_fold === 0 || normStatus.dst_fold === 1
            ? String(normStatus.dst_fold)
            : "",
        description: "",
      });
    } catch (err) {
      notify(err.message || "Failed to load evidence details.", "error");
    } finally {
      setDetailLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    if (selectedId) loadDetail(selectedId);
  }, [selectedId, loadDetail]);

  const handleUpload = async () => {
    if (!selectedFile) {
      notify("Select a .log, .txt, or .json file first.", "error");
      return;
    }
    setUploading(true);
    setUploadProgress(0);
    setLastUploaded(null);
    try {
      const created = await api.uploadEvidence(selectedFile, uploadSourceType, setUploadProgress);
      setLastUploaded(created);
      setSelectedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = "";
      notify(`Uploaded ${created.original_filename} (${created.evidence_id}).`, "success");
      setPage(1);
      await loadList();
      setSelectedId(created.evidence_id);
    } catch (err) {
      notify(err.message || "Evidence upload failed.", "error");
    } finally {
      setUploading(false);
    }
  };

  const runEvidenceAction = async (actionKey, fn, successMsg) => {
    if (!selectedId) return;
    setActionBusy(actionKey);
    try {
      const res = await fn();
      notify(typeof successMsg === "function" ? successMsg(res) : successMsg, "success");
      await Promise.all([loadList(), loadDetail(selectedId)]);
    } catch (err) {
      notify(err.message || `Action '${actionKey}' failed.`, "error");
    } finally {
      setActionBusy(null);
    }
  };

  const handleConfigureNorm = async (e) => {
    e.preventDefault();
    const payload = {
      timezone: normForm.timezone.trim() || null,
      reference_year: normForm.reference_year.trim() ? Number(normForm.reference_year) : null,
      clock_offset_seconds: Number(normForm.clock_offset_seconds || 0),
      dst_fold: normForm.dst_fold === "" ? null : Number(normForm.dst_fold),
      description: normForm.description.trim() || null,
    };
    await runEvidenceAction(
      "configure",
      () => api.configureNormalization(selectedId, payload),
      "Normalization configuration saved."
    );
  };

  const copyHash = (hash) => {
    navigator.clipboard?.writeText(hash).then(
      () => notify("SHA-256 fingerprint copied.", "info"),
      () => notify("Unable to copy hash.", "error")
    );
  };

  return (
    <div className="space-y-6">
      {/* Upload Card */}
      <section className="card p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-white">Collect New Evidence</h2>
            <p className="text-xs text-slate-400">
              Accepted formats: <code className="text-cyan-300">.log</code>,{" "}
              <code className="text-cyan-300">.txt</code>,{" "}
              <code className="text-cyan-300">.json</code> · Max size: {MAX_UPLOAD_MB} MB · Original bytes are preserved unchanged.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              const file = e.dataTransfer.files?.[0];
              if (file) setSelectedFile(file);
            }}
            className={`flex flex-col items-center justify-center rounded-xl border-2 border-dashed px-4 py-6 text-center transition-colors lg:col-span-2 ${
              dragActive
                ? "border-cyan-400 bg-cyan-500/10"
                : "border-slate-700 bg-slate-950/50 hover:border-slate-600"
            }`}
          >
            <UploadIcon className="h-6 w-6 text-cyan-400" />
            <p className="mt-2 text-sm text-slate-200">
              {selectedFile ? (
                <span className="font-medium text-cyan-300">
                  {selectedFile.name} ({formatBytes(selectedFile.size)})
                </span>
              ) : (
                "Drag and drop a log file here, or browse from disk"
              )}
            </p>
            <input
              ref={fileInputRef}
              type="file"
              accept={ACCEPTED_EXTS}
              className="hidden"
              onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="btn-secondary mt-3 text-xs"
            >
              Browse Files
            </button>
          </div>

          <div className="flex flex-col justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/50 p-4">
            <div>
              <label htmlFor="upload-source-type" className="mb-1.5 block text-xs font-medium text-slate-300">
                Source Type
              </label>
              <select
                id="upload-source-type"
                value={uploadSourceType}
                onChange={(e) => setUploadSourceType(e.target.value)}
                className="input-field"
              >
                <option value="auto">Auto-detect (conservative)</option>
                <option value="linux_syslog">Linux Syslog</option>
                <option value="apache_access">Apache Access Log</option>
                <option value="firewall">Firewall Log</option>
                <option value="generic">Generic (preserve only)</option>
              </select>
            </div>

            {uploading && (
              <div className="space-y-1">
                <div className="flex justify-between text-xs text-slate-400">
                  <span>Uploading…</span>
                  <span>{uploadProgress}%</span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="h-full bg-cyan-400 transition-all"
                    style={{ width: `${uploadProgress}%` }}
                  />
                </div>
              </div>
            )}

            <button
              type="button"
              onClick={handleUpload}
              disabled={!selectedFile || uploading}
              className="btn-primary w-full"
            >
              {uploading ? "Preserving & Hashing…" : "Upload Evidence"}
            </button>

            {lastUploaded && (
              <p className="text-xs text-emerald-300">
                Stored: <span className="font-mono">{lastUploaded.evidence_id}</span>
              </p>
            )}
          </div>
        </div>
      </section>

      {/* Evidence Table */}
      <section className="card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-5 py-4">
          <h2 className="text-sm font-semibold text-white">
            Collected Evidence ({evidenceList.total})
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <SearchIcon className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-500" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                placeholder="Search filename…"
                aria-label="Search evidence filename"
                className="input-field w-48 py-1.5 pl-8 text-xs"
              />
            </div>
            <select
              value={sourceFilter}
              onChange={(e) => {
                setSourceFilter(e.target.value);
                setPage(1);
              }}
              aria-label="Filter by source type"
              className="input-field w-40 py-1.5 text-xs"
            >
              <option value="">All sources</option>
              <option value="linux_syslog">Linux Syslog</option>
              <option value="apache_access">Apache Access</option>
              <option value="firewall">Firewall</option>
              <option value="generic">Generic</option>
            </select>
          </div>
        </div>

        {error && <div className="p-4"><ErrorBanner message={error} onRetry={loadList} /></div>}

        {loading ? (
          <LoadingState label="Loading evidence inventory…" />
        ) : evidenceList.items.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No matching evidence files"
              description="Upload a log file above or adjust your search/source filters."
            />
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-slate-950/60 text-xs uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-5 py-3">Filename</th>
                    <th className="px-5 py-3">Evidence ID</th>
                    <th className="px-5 py-3">Source</th>
                    <th className="px-5 py-3">Size</th>
                    <th className="px-5 py-3">SHA-256</th>
                    <th className="px-5 py-3">Integrity</th>
                    <th className="px-5 py-3">Collected (UTC)</th>
                    <th className="px-5 py-3 text-right">Inspect</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {evidenceList.items.map((item) => {
                    const isSelected = selectedId === item.evidence_id;
                    return (
                      <tr
                        key={item.evidence_id}
                        className={`cursor-pointer transition-colors ${
                          isSelected ? "bg-cyan-500/10" : "hover:bg-slate-800/30"
                        }`}
                        onClick={() => {
                          setSelectedId(item.evidence_id);
                          setDetailTab("overview");
                        }}
                      >
                        <td className="px-5 py-3 font-medium text-slate-100">{item.original_filename}</td>
                        <td className="px-5 py-3 font-mono text-xs text-cyan-300">{item.evidence_id}</td>
                        <td className="px-5 py-3 text-slate-300">{humanSourceType(item.source_type)}</td>
                        <td className="px-5 py-3 text-slate-400">{formatBytes(item.file_size)}</td>
                        <td className="px-5 py-3 font-mono text-xs text-slate-400" title={item.sha256_hash}>
                          {shortHash(item.sha256_hash, 8)}
                        </td>
                        <td className="px-5 py-3">
                          <StatusBadge value={item.integrity_status} />
                        </td>
                        <td className="px-5 py-3 font-mono text-xs text-slate-400">
                          {formatUtc(item.collection_timestamp_utc)}
                        </td>
                        <td className="px-5 py-3 text-right">
                          <button
                            type="button"
                            className="btn-secondary px-2.5 py-1 text-xs"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedId(item.evidence_id);
                            }}
                          >
                            {isSelected ? "Selected" : "Inspect"}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {evidenceList.total_pages > 1 && (
              <div className="flex items-center justify-between border-t border-slate-800 px-5 py-3 text-xs text-slate-400">
                <span>
                  Page {evidenceList.page} of {evidenceList.total_pages}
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
                    disabled={page >= evidenceList.total_pages}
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

      {/* Evidence Detail Inspector */}
      {selectedId && (
        <section className="card p-5">
          {detailLoading || !detail ? (
            <LoadingState label={`Loading details for ${selectedId}…`} />
          ) : (
            <div className="space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
                <div>
                  <div className="flex items-center gap-2.5">
                    <h2 className="text-base font-semibold text-white">{detail.meta.original_filename}</h2>
                    <StatusBadge value={detail.meta.integrity_status} />
                  </div>
                  <p className="mt-1 font-mono text-xs text-cyan-300">{detail.meta.evidence_id}</p>
                  <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-slate-400">
                    <span>SHA-256 fingerprint:</span>
                    <code className="break-all rounded bg-slate-950 px-2 py-0.5 text-[11px] text-slate-300">
                      {detail.meta.sha256_hash}
                    </code>
                    <button
                      type="button"
                      onClick={() => copyHash(detail.meta.sha256_hash)}
                      className="btn-ghost p-1 text-xs"
                      aria-label="Copy SHA-256 hash"
                    >
                      <CopyIcon className="h-3.5 w-3.5" />
                    </button>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500">
                    SHA-256 is an integrity fingerprint confirming byte consistency against the stored baseline—not proof of authenticity or legal admissibility.
                  </p>
                </div>

                {/* Workflow Actions */}
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={!!actionBusy}
                    onClick={() =>
                      runEvidenceAction(
                        "verify",
                        () => api.verifyEvidence(selectedId),
                        (res) => `Integrity check: ${res.status}`
                      )
                    }
                    className="btn-secondary text-xs"
                  >
                    {actionBusy === "verify" ? "Verifying…" : "Verify Integrity"}
                  </button>
                  <button
                    type="button"
                    disabled={!!actionBusy}
                    onClick={() => {
                      if (detail.events.total > 0 || detail.gaps.total > 0) {
                        setConfirmReparseOpen(true);
                      } else {
                        runEvidenceAction(
                          "parse",
                          () => api.parseEvidence(selectedId),
                          (res) =>
                            `Parsed ${res.parsed_events_count} events (${res.parsing_gaps_count} gaps).`
                        );
                      }
                    }}
                    className="btn-secondary text-xs"
                  >
                    {actionBusy === "parse" ? "Parsing…" : "Parse Evidence"}
                  </button>
                  <button
                    type="button"
                    disabled={!!actionBusy || detail.normStatus.total_events === 0}
                    onClick={() =>
                      runEvidenceAction(
                        "normalize",
                        () => api.normalizeEvidence(selectedId),
                        (res) =>
                          `Normalized ${res.normalized_events_count}/${res.total_events} events (${res.unresolved_events_count} unresolved).`
                      )
                    }
                    className="btn-primary text-xs"
                  >
                    {actionBusy === "normalize" ? "Normalizing…" : "Normalize Timestamps"}
                  </button>
                </div>
              </div>

              {/* Detail Sub-tabs */}
              <div className="flex flex-wrap gap-1 border-b border-slate-800">
                {[
                  { id: "overview", label: "Overview & Normalization Config" },
                  { id: "events", label: `Normalized Events (${detail.normEvents.total})` },
                  { id: "gaps", label: `Parsing Gaps (${detail.gaps.total})` },
                  { id: "custody", label: `Custody History (${detail.custody.length})` },
                ].map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setDetailTab(tab.id)}
                    className={`border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
                      detailTab === tab.id
                        ? "border-cyan-400 text-cyan-300"
                        : "border-transparent text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {detailTab === "overview" && (
                <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                  {/* Status Summary */}
                  <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/50 p-4 text-sm">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      Processing Status
                    </h3>
                    <dl className="grid grid-cols-2 gap-3 text-xs">
                      <div>
                        <dt className="text-slate-500">Source Type</dt>
                        <dd className="mt-0.5 font-medium text-slate-200">{humanSourceType(detail.meta.source_type)}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">File Size</dt>
                        <dd className="mt-0.5 font-medium text-slate-200">{formatBytes(detail.meta.file_size)}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Parsed Events</dt>
                        <dd className="mt-0.5 font-medium text-slate-200">{detail.events.total}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Parsing Gaps</dt>
                        <dd className="mt-0.5 font-medium text-amber-300">{detail.gaps.total}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Normalization Status</dt>
                        <dd className="mt-0.5"><StatusBadge value={detail.normStatus.normalization_status} /></dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Unresolved Timestamps</dt>
                        <dd className="mt-0.5 font-medium text-violet-300">
                          {detail.normStatus.unresolved_events_count}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Active Timezone</dt>
                        <dd className="mt-0.5 font-mono text-slate-200">
                          {detail.normStatus.configured_timezone || "unset"}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Active Offset / Year</dt>
                        <dd className="mt-0.5 font-mono text-slate-200">
                          {detail.normStatus.clock_offset_seconds}s / {detail.normStatus.reference_year ?? "unset"}
                        </dd>
                      </div>
                    </dl>
                  </div>

                  {/* Normalization Config Form */}
                  <form
                    onSubmit={handleConfigureNorm}
                    className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/50 p-4"
                  >
                    <div>
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                        Configure Timestamp Normalization
                      </h3>
                      <p className="mt-1 text-[11px] text-amber-300/90">
                        Clock offsets are strictly investigator-supplied assumptions—TraceGuard does not automatically discover actual clock skew.
                      </p>
                    </div>
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-xs text-slate-400">IANA Timezone</label>
                        <input
                          list="common-tz-list"
                          value={normForm.timezone}
                          onChange={(e) => setNormForm({ ...normForm, timezone: e.target.value })}
                          className="input-field py-1.5 text-xs"
                          placeholder="e.g. Asia/Kolkata"
                        />
                        <datalist id="common-tz-list">
                          {COMMON_TIMEZONES.map((tz) => (
                            <option key={tz} value={tz} />
                          ))}
                        </datalist>
                      </div>
                      <div>
                        <label className="mb-1 block text-xs text-slate-400">Reference Year</label>
                        <input
                          type="number"
                          min="1970"
                          max="2100"
                          value={normForm.reference_year}
                          onChange={(e) => setNormForm({ ...normForm, reference_year: e.target.value })}
                          className="input-field py-1.5 text-xs"
                          placeholder="2026"
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs text-slate-400">
                          Clock Offset (seconds)
                        </label>
                        <input
                          type="number"
                          min="-86400"
                          max="86400"
                          value={normForm.clock_offset_seconds}
                          onChange={(e) =>
                            setNormForm({ ...normForm, clock_offset_seconds: e.target.value })
                          }
                          className="input-field py-1.5 text-xs"
                        />
                        <span className="mt-0.5 block text-[10px] text-slate-500">
                          + = clock ahead (corrected = UTC − offset)
                        </span>
                      </div>
                      <div>
                        <label className="mb-1 block text-xs text-slate-400">DST Fold (optional)</label>
                        <select
                          value={normForm.dst_fold}
                          onChange={(e) => setNormForm({ ...normForm, dst_fold: e.target.value })}
                          className="input-field py-1.5 text-xs"
                        >
                          <option value="">Unset (flag ambiguous)</option>
                          <option value="0">0 (first occurrence / DST)</option>
                          <option value="1">1 (second occurrence / STD)</option>
                        </select>
                      </div>
                    </div>
                    <div>
                      <label className="mb-1 block text-xs text-slate-400">Assumption Notes</label>
                      <input
                        type="text"
                        value={normForm.description}
                        onChange={(e) => setNormForm({ ...normForm, description: e.target.value })}
                        placeholder="Optional investigator note on timezone or skew source"
                        className="input-field py-1.5 text-xs"
                      />
                    </div>
                    <button type="submit" disabled={!!actionBusy} className="btn-secondary text-xs">
                      {actionBusy === "configure" ? "Saving…" : "Save Normalization Settings"}
                    </button>
                  </form>
                </div>
              )}

              {detailTab === "events" && (
                <div className="overflow-x-auto">
                  {detail.normEvents.items.length === 0 ? (
                    <EmptyState title="No parsed events" description="Run 'Parse Evidence' first." />
                  ) : (
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-800 bg-slate-950/60 uppercase text-slate-400">
                        <tr>
                          <th className="px-3 py-2">Line</th>
                          <th className="px-3 py-2">Event Type</th>
                          <th className="px-3 py-2">Original TS</th>
                          <th className="px-3 py-2">TZ</th>
                          <th className="px-3 py-2">Normalized UTC</th>
                          <th className="px-3 py-2">Corrected UTC</th>
                          <th className="px-3 py-2">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {detail.normEvents.items.map((ev) => (
                          <tr key={ev.event_id} className="hover:bg-slate-800/30">
                            <td className="px-3 py-2 font-mono text-slate-400">{ev.source_line_number}</td>
                            <td className="px-3 py-2 text-slate-200">{ev.event_type}</td>
                            <td className="px-3 py-2 font-mono text-slate-400">{ev.original_timestamp || "—"}</td>
                            <td className="px-3 py-2 font-mono text-slate-400">{ev.timezone || "—"}</td>
                            <td className="px-3 py-2 font-mono text-slate-300">{ev.normalized_timestamp_utc || "—"}</td>
                            <td className="px-3 py-2 font-mono text-cyan-300">{ev.corrected_timestamp_utc || "—"}</td>
                            <td className="px-3 py-2">
                              <StatusBadge value={ev.resolution_status} />
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              )}

              {detailTab === "gaps" && (
                <div className="overflow-x-auto">
                  {detail.gaps.items.length === 0 ? (
                    <EmptyState title="No parsing gaps" description="All records matched the parser format." />
                  ) : (
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-800 bg-slate-950/60 uppercase text-slate-400">
                        <tr>
                          <th className="px-3 py-2">Line</th>
                          <th className="px-3 py-2">Parser</th>
                          <th className="px-3 py-2">Failure Reason</th>
                          <th className="px-3 py-2">Raw Record</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {detail.gaps.items.map((gap) => (
                          <tr key={gap.id} className="hover:bg-slate-800/30">
                            <td className="px-3 py-2 font-mono text-amber-300">{gap.source_line_number}</td>
                            <td className="px-3 py-2 font-mono text-slate-400">{gap.parser_name}</td>
                            <td className="px-3 py-2 text-slate-200">{gap.failure_reason}</td>
                            <td className="px-3 py-2 font-mono text-slate-400">{gap.raw_record}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              )}

              {detailTab === "custody" && (
                <div className="space-y-2">
                  {detail.custody.map((entry) => (
                    <div
                      key={entry.id}
                      className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <StatusBadge value={entry.action_type} />
                          <span className="text-slate-400">by {entry.performed_by}</span>
                        </div>
                        <span className="font-mono text-slate-500">
                          {formatUtc(entry.action_timestamp_utc)}
                        </span>
                      </div>
                      <p className="mt-1.5 text-slate-300">{entry.description}</p>
                      <p className="mt-1 font-mono text-[11px] text-slate-500">
                        Current: {shortHash(entry.current_hash, 12)}
                        {entry.previous_hash ? ` · Previous: ${shortHash(entry.previous_hash, 12)}` : ""}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </section>
      )}

      <ConfirmDialog
        open={confirmReparseOpen}
        title="Re-parse evidence file?"
        message="This will atomically replace previously parsed events and parsing gaps for this evidence record. The original uploaded file and SHA-256 baseline hash will remain untouched."
        confirmLabel="Re-parse"
        onCancel={() => setConfirmReparseOpen(false)}
        onConfirm={() => {
          setConfirmReparseOpen(false);
          runEvidenceAction(
            "parse",
            () => api.parseEvidence(selectedId),
            (res) => `Re-parsed ${res.parsed_events_count} events (${res.parsing_gaps_count} gaps).`
          );
        }}
      />
    </div>
  );
}
