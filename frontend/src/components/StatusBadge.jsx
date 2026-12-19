const STYLE_MAP = {
  // Integrity / Validation
  VERIFIED: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  PASS: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  COMPLETED: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  COMPLETE: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  COLLECTED: "bg-sky-500/15 text-sky-300 ring-sky-500/30",
  PENDING: "bg-slate-700/60 text-slate-300 ring-slate-600/50",
  PARTIAL: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  COMPLETED_WITH_GAPS: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  MISMATCH: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
  "NEEDS REVIEW": "bg-rose-500/15 text-rose-300 ring-rose-500/30",
  MISSING: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
  FAILED: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
  NO_MEASUREMENTS: "bg-slate-700/60 text-slate-300 ring-slate-600/50",
  MISSING_MANUAL_BASELINE: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  MISSING_ASSISTED_MEASUREMENTS: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  // Severity
  warning: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  error: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
  critical: "bg-rose-500/20 text-rose-200 ring-rose-500/40",
  alert: "bg-rose-500/20 text-rose-200 ring-rose-500/40",
  notice: "bg-sky-500/15 text-sky-300 ring-sky-500/30",
  info: "bg-slate-700/50 text-slate-300 ring-slate-600/40",
  // Match strength & difficulty
  high: "bg-cyan-500/15 text-cyan-300 ring-cyan-500/30",
  medium: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  beginner: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  intermediate: "bg-sky-500/15 text-sky-300 ring-sky-500/30",
  advanced: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  // Gap types
  parsing: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  normalization: "bg-violet-500/15 text-violet-300 ring-violet-500/30",
};

export function StatusBadge({ value, label, className = "" }) {
  const key = String(value || "");
  const classes =
    STYLE_MAP[key] ||
    STYLE_MAP[key.toUpperCase()] ||
    STYLE_MAP[key.toLowerCase()] ||
    "bg-slate-800 text-slate-300 ring-slate-700";

  return (
    <span
      className={`inline-flex items-center whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ${classes} ${className}`}
    >
      {label ?? value ?? "—"}
    </span>
  );
}
