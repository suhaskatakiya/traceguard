export function formatBytes(bytes) {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatPct(value) {
  if (value === null || value === undefined || Number.isNaN(value)) return "N/A";
  return `${Number(value).toFixed(2)}%`;
}

export function formatSeconds(value) {
  if (value === null || value === undefined || Number.isNaN(value)) return "N/A";
  const num = Number(value);
  if (Math.abs(num) >= 60) {
    const mins = Math.floor(Math.abs(num) / 60);
    const secs = (Math.abs(num) % 60).toFixed(1);
    const sign = num < 0 ? "-" : "";
    return `${sign}${mins}m ${secs}s (${num.toFixed(1)}s)`;
  }
  return `${num.toFixed(1)}s`;
}

export function shortHash(hash, len = 12) {
  if (!hash) return "—";
  if (hash.length <= len * 2) return hash;
  return `${hash.slice(0, len)}…${hash.slice(-6)}`;
}

export function formatUtc(ts) {
  if (!ts) return "—";
  return ts.replace("T", " ").replace("+00:00", "Z");
}

export function humanSourceType(sourceType) {
  const map = {
    linux_syslog: "Linux Syslog",
    apache_access: "Apache Access",
    firewall: "Firewall",
    generic: "Generic",
  };
  return map[sourceType] || sourceType || "Unknown";
}

export const COMMON_TIMEZONES = [
  "UTC",
  "Asia/Kolkata",
  "Europe/Berlin",
  "Europe/London",
  "America/New_York",
  "America/Chicago",
  "America/Los_Angeles",
  "Asia/Singapore",
  "Asia/Tokyo",
  "Australia/Sydney",
];
