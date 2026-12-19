/**
 * Centralized TraceGuard API service matching FastAPI backend routes exactly.
 */

const API_BASE = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/$/, "");

function buildUrl(path, params) {
  const url = `${API_BASE}${path}`;
  if (!params) return url;
  const qs = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "") {
      qs.set(key, String(value));
    }
  });
  const queryStr = qs.toString();
  return queryStr ? `${url}?${queryStr}` : url;
}

function parseErrorMessage(payload, status) {
  if (!payload) return `Request failed (HTTP ${status}).`;
  if (typeof payload.detail === "string") return payload.detail;
  if (Array.isArray(payload.detail)) {
    return payload.detail
      .map((item) => `${(item.loc || []).slice(1).join(".") || "field"}: ${item.msg}`)
      .join("; ");
  }
  return `Request failed (HTTP ${status}).`;
}

async function request(path, { method = "GET", params, body, headers } = {}) {
  const url = buildUrl(path, params);
  const options = { method, headers: { ...(headers || {}) } };
  if (body !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }

  let response;
  try {
    response = await fetch(url, options);
  } catch {
    throw new Error("Unable to reach the TraceGuard backend API. Confirm FastAPI is running on port 8000.");
  }

  let data = null;
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    try {
      data = await response.json();
    } catch {
      data = null;
    }
  }

  if (!response.ok) {
    throw new Error(parseErrorMessage(data, response.status));
  }
  return data;
}

export const api = {
  // Health & System
  getHealth: () => request("/api/health"),
  getDatabaseStatus: () => request("/api/system/database-status"),

  // Evidence
  listEvidence: (params) => request("/api/evidence", { params }),
  getEvidence: (evidenceId) => request(`/api/evidence/${encodeURIComponent(evidenceId)}`),
  verifyEvidence: (evidenceId) =>
    request(`/api/evidence/${encodeURIComponent(evidenceId)}/verify`, { method: "POST" }),
  getEvidenceCustody: (evidenceId) =>
    request(`/api/evidence/${encodeURIComponent(evidenceId)}/custody`),

  uploadEvidence: (file, sourceType, onProgress) =>
    new Promise((resolve, reject) => {
      const formData = new FormData();
      formData.append("file", file);
      if (sourceType && sourceType !== "auto") {
        formData.append("source_type", sourceType);
      }

      const xhr = new XMLHttpRequest();
      xhr.open("POST", buildUrl("/api/evidence/upload"));

      xhr.upload.onprogress = (event) => {
        if (event.lengthComputable && typeof onProgress === "function") {
          onProgress(Math.round((event.loaded / event.total) * 100));
        }
      };

      xhr.onload = () => {
        let payload = null;
        try {
          payload = xhr.responseText ? JSON.parse(xhr.responseText) : null;
        } catch {
          payload = null;
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(payload);
        } else {
          reject(new Error(parseErrorMessage(payload, xhr.status)));
        }
      };

      xhr.onerror = () => {
        reject(
          new Error(
            "Upload failed: unable to reach the TraceGuard backend API. Confirm FastAPI is running."
          )
        );
      };

      xhr.send(formData);
    }),

  // Parsing
  parseEvidence: (evidenceId) =>
    request(`/api/parsing/${encodeURIComponent(evidenceId)}/parse`, { method: "POST" }),
  getParsedEvents: (evidenceId, params) =>
    request(`/api/parsing/${encodeURIComponent(evidenceId)}/events`, { params }),
  getParsingGaps: (evidenceId, params) =>
    request(`/api/parsing/${encodeURIComponent(evidenceId)}/gaps`, { params }),

  // Normalization
  configureNormalization: (evidenceId, payload) =>
    request(`/api/normalization/${encodeURIComponent(evidenceId)}/configure`, {
      method: "POST",
      body: payload,
    }),
  normalizeEvidence: (evidenceId) =>
    request(`/api/normalization/${encodeURIComponent(evidenceId)}/normalize`, {
      method: "POST",
    }),
  getNormalizationStatus: (evidenceId) =>
    request(`/api/normalization/${encodeURIComponent(evidenceId)}/status`),
  getNormalizedEvents: (evidenceId, params) =>
    request(`/api/normalization/${encodeURIComponent(evidenceId)}/events`, { params }),

  // Unified Timeline & Correlation
  getTimeline: (params) => request("/api/timeline", { params }),
  getTimelineSummary: () => request("/api/timeline/summary"),
  getUnresolvedEvents: (params) => request("/api/timeline/unresolved", { params }),
  getCorrelations: (params) => request("/api/correlation", { params }),
  getCorrelationDetail: (correlationId, params) =>
    request(`/api/correlation/${encodeURIComponent(correlationId)}`, { params }),

  // Scenarios
  listScenarios: () => request("/api/scenarios"),
  getScenario: (scenarioId) => request(`/api/scenarios/${encodeURIComponent(scenarioId)}`),
  prepareScenario: (scenarioId) =>
    request(`/api/scenarios/${encodeURIComponent(scenarioId)}/prepare`, { method: "POST" }),
  listScenarioRuns: (params) => request("/api/scenarios/runs", { params }),
  getScenarioRun: (runId) => request(`/api/scenarios/runs/${encodeURIComponent(runId)}`),
  getScenarioRunResults: (runId) =>
    request(`/api/scenarios/runs/${encodeURIComponent(runId)}/results`),

  // Analytics & Triage Evaluation
  getGapSummary: (params) => request("/api/analytics/gaps/summary", { params }),
  getGapsBySource: (params) => request("/api/analytics/gaps/by-source", { params }),
  getGapsByCategory: (params) => request("/api/analytics/gaps/by-category", { params }),
  getGapDetails: (params) => request("/api/analytics/gaps/details", { params }),

  getTriageTasks: () => request("/api/analytics/triage/tasks"),
  getTriageMeasurements: (params) => request("/api/analytics/triage/measurements", { params }),
  submitTriageMeasurement: (payload) =>
    request("/api/analytics/triage/measurements", { method: "POST", body: payload }),
  getTriageComparison: (params) => request("/api/analytics/triage/comparison", { params }),
  getTriageComparisonByTask: (taskId, params) =>
    request(`/api/analytics/triage/comparison/${encodeURIComponent(taskId)}`, { params }),

  // Reports (PDF Generation & Download)
  generateReport: (payload) =>
    request("/api/reports/generate", { method: "POST", body: payload }),
  listReports: () => request("/api/reports"),
  getReport: (reportId) => request(`/api/reports/${encodeURIComponent(reportId)}`),
  downloadReportPdf: async (reportId) => {
    const url = buildUrl(`/api/reports/${encodeURIComponent(reportId)}/download`);
    let response;
    try {
      response = await fetch(url);
    } catch {
      throw new Error("Unable to reach the TraceGuard backend API while downloading PDF.");
    }
    if (!response.ok) {
      let payload = null;
      try {
        payload = await response.json();
      } catch {
        payload = null;
      }
      throw new Error(parseErrorMessage(payload, response.status));
    }
    const contentType = response.headers.get("content-type") || "";
    if (!contentType.includes("application/pdf")) {
      throw new Error("Server did not return a valid PDF document.");
    }
    return response.blob();
  },
};
