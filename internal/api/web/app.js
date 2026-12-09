"use strict";

const csrfToken = document.querySelector('meta[name="csrf-token"]').content;
const curlInput = document.querySelector("#curl-command");
const intervalInput = document.querySelector("#interval-ms");
const parallelInput = document.querySelector("#requests-per-batch");
const configRoot = document.querySelector("#execution-config");
const expectedCount = document.querySelector("#expected-count");
const executeButton = document.querySelector("#execute");
const stopButton = document.querySelector("#stop");
const clearButton = document.querySelector("#clear");
const phasePill = document.querySelector("#phase-pill");
const statusMessage = document.querySelector("#status-message");
const progressTrack = document.querySelector("#progress-track");
const progressFill = document.querySelector("#progress-fill");
const progressLabel = document.querySelector("#progress-label");
const countdown = document.querySelector("#countdown");
const results = document.querySelector("#results");
const executionIDLabel = document.querySelector("#execution-id");
const durationMS = Number(configRoot.dataset.durationMs);
const warmupDelayMS = Number(configRoot.dataset.warmupMs);
const maxRequests = Number(configRoot.dataset.maxRequests);
const maxRate = Number(configRoot.dataset.maxRate);
let activeExecutionID = "";
let events = null;
let lastCompleted = 0;
let activeTotal = Number(intervalInput.value) > 0
  ? (Math.floor((durationMS - 1) / Number(intervalInput.value)) + 1) * Number(parallelInput.value)
  : 0;
let isBusy = false;

const terminal = new Set(["completed", "cancelled", "failed"]);
const phaseLabel = {
  preparing: "Preparing",
  resolving_dns: "Resolving DNS",
  establishing_tcp: "Establishing TCP connections",
  completing_tls: "Completing TLS handshakes",
  connections_ready: "Connections ready",
  waiting: "Waiting",
  executing: "Executing requests",
  completed: "Completed",
  cancelled: "Cancelled",
  failed: "Failed"
};

executeButton.addEventListener("click", startRun);
stopButton.addEventListener("click", stopRun);
clearButton.addEventListener("click", () => {
  curlInput.value = "";
  curlInput.focus();
});
intervalInput.addEventListener("input", updateConfigurationPreview);
parallelInput.addEventListener("input", updateConfigurationPreview);
document.querySelector("#logout").addEventListener("click", logout);
updateConfigurationPreview();

async function startRun() {
  const curl = curlInput.value.trim();
  if (!curl) {
    setStatus("failed", "Paste a complete cURL command first.");
    curlInput.focus();
    return;
  }
  const config = selectedConfiguration();
  if (!config.valid) {
    updateConfigurationPreview();
    setStatus("failed", config.error);
    return;
  }
  activeTotal = config.totalRequests;
  resetResults();
  lastCompleted = 0;
  setBusy(true);
  executionIDLabel.textContent = "Starting execution…";
  setStatus("preparing", "Starting the backend execution…");
  try {
    const response = await fetch("/api/v1/execute", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
        "Prefer": "respond-async"
      },
      body: JSON.stringify({
        curl,
        warmup_delay_ms: warmupDelayMS,
        interval_ms: config.intervalMS,
        duration_ms: durationMS,
        parallel_requests: config.parallelRequests
      })
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      setBusy(false);
      setStatus("failed", data.error || ("Execution request failed (" + response.status + ")."));
      return;
    }
    activeExecutionID = data.execution_id || data.id;
    if (!activeExecutionID) {
      setBusy(false);
      setStatus("failed", "The service accepted a run without returning an execution ID.");
      executionIDLabel.textContent = "No execution ID returned";
      return;
    }
    executionIDLabel.textContent = "Execution ID: " + activeExecutionID;
    stopButton.disabled = false;
    events = new EventSource(data.events_url || ("/api/v1/executions/" + encodeURIComponent(activeExecutionID) + "/events"));
    events.addEventListener("update", onUpdate);
    events.onerror = () => {
      if (activeExecutionID && events && events.readyState === EventSource.CLOSED) {
        setStatus("failed", "The live status stream closed unexpectedly.");
        finishRun();
      }
    };
  } catch (_) {
    setBusy(false);
    setStatus("failed", "Unable to reach the local service. Try again.");
  }
}

function onUpdate(event) {
  let update;
  try { update = JSON.parse(event.data); } catch (_) { return; }
  if (update.completed_requests !== undefined) {
    lastCompleted = Math.max(lastCompleted, update.completed_requests);
  }
  const total = Number.isFinite(update.total_requests) ? update.total_requests : activeTotal;
  const complete = Math.min(lastCompleted, total);
  const terminalPhase = terminal.has(update.phase);
  const percent = terminalPhase && update.phase === "completed" ? 100 : (total ? complete / total * 100 : 0);
  progressFill.style.width = String(Math.max(0, Math.min(100, percent))) + "%";
  progressTrack.setAttribute("aria-valuenow", String(Math.round(percent)));
  progressLabel.textContent = complete + " of " + total + " requests";
  countdown.textContent = update.phase === "waiting" && update.remaining_ms > 0
    ? Math.ceil(update.remaining_ms / 1000) + " seconds remaining"
    : "";
  setStatus(update.phase, update.message || phaseLabel[update.phase] || update.phase);
  if (update.report) renderReport(update.report, total);
  if (terminalPhase) finishRun();
}

async function stopRun() {
  if (!activeExecutionID) return;
  stopButton.disabled = true;
  statusMessage.textContent = "Cancellation requested…";
  try {
    const response = await fetch("/api/v1/executions/" + encodeURIComponent(activeExecutionID) + "/cancel", {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-CSRF-Token": csrfToken }
    });
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      statusMessage.textContent = data.error || "Could not cancel this execution.";
      stopButton.disabled = false;
    }
  } catch (_) {
    statusMessage.textContent = "Unable to reach the local service to cancel.";
    stopButton.disabled = false;
  }
}

async function logout() {
  try {
    await fetch("/api/v1/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-CSRF-Token": csrfToken }
    });
  } finally {
    window.location.assign("/login");
  }
}

function finishRun() {
  activeExecutionID = "";
  setBusy(false);
  if (events) events.close();
  events = null;
}

function setBusy(busy) {
  isBusy = busy;
  intervalInput.disabled = busy;
  parallelInput.disabled = busy;
  curlInput.disabled = busy;
  clearButton.disabled = busy;
  stopButton.disabled = !busy || !activeExecutionID;
  executeButton.disabled = busy || !selectedConfiguration().valid;
}

function setStatus(phase, message) {
  phasePill.textContent = phaseLabel[phase] || phase;
  phasePill.className = "status-pill";
  if (["executing", "waiting", "preparing", "resolving_dns", "establishing_tcp", "completing_tls"].includes(phase)) phasePill.classList.add("running");
  if (phase === "completed") phasePill.classList.add("success");
  if (phase === "failed" || phase === "cancelled") phasePill.classList.add("failure");
  statusMessage.textContent = message;
}

function resetResults() {
  results.hidden = true;
  document.querySelector("#metric-grid").replaceChildren();
  document.querySelector("#request-rows").replaceChildren();
  document.querySelector("#status-distribution").textContent = "No responses yet.";
  document.querySelector("#result-protocol").textContent = "";
  document.querySelector("#request-count").textContent = "";
  progressFill.style.width = "0%";
  progressTrack.setAttribute("aria-valuenow", "0");
  progressLabel.textContent = "0 of " + activeTotal + " requests";
  countdown.textContent = "";
}

function selectedConfiguration() {
  const intervalMS = intervalInput.valueAsNumber;
  const parallelRequests = parallelInput.valueAsNumber;
  if (!Number.isInteger(intervalMS) || intervalMS < Number(intervalInput.min) || intervalMS > Number(intervalInput.max)) {
    return { valid: false, error: "Interval must be a whole number between " + intervalInput.min + " and " + intervalInput.max + " milliseconds." };
  }
  if (!Number.isInteger(parallelRequests) || parallelRequests < Number(parallelInput.min) || parallelRequests > Number(parallelInput.max)) {
    return { valid: false, error: "Requests per batch must be a whole number between " + parallelInput.min + " and " + parallelInput.max + "." };
  }
  const batches = Math.floor((durationMS - 1) / intervalMS) + 1;
  const totalRequests = batches * parallelRequests;
  if (totalRequests > maxRequests) {
    return { valid: false, intervalMS, parallelRequests, batches, totalRequests, error: "This configuration exceeds the server request-count limit of " + maxRequests + "." };
  }
  if ((parallelRequests * 1000 / intervalMS) > maxRate) {
    return { valid: false, intervalMS, parallelRequests, batches, totalRequests, error: "This configuration exceeds the server rate limit of " + maxRate + " requests per second." };
  }
  return { valid: true, intervalMS, parallelRequests, batches, totalRequests };
}

function updateConfigurationPreview() {
  const config = selectedConfiguration();
  if (config.totalRequests === undefined) {
    expectedCount.textContent = "Expected requests: enter whole-number values within the displayed limits.";
  } else {
    expectedCount.textContent = "Expected requests: " + config.totalRequests.toLocaleString() + " across " + config.batches + " batches" + (config.valid ? "" : " — " + config.error);
  }
  expectedCount.classList.toggle("invalid", !config.valid);
  expectedCount.setAttribute("aria-invalid", String(!config.valid));
  if (!isBusy) {
    activeTotal = config.totalRequests || 0;
    progressLabel.textContent = "0 of " + activeTotal + " requests";
    executeButton.disabled = !config.valid;
  }
}

function renderReport(report, plannedTotal) {
  results.hidden = false;
  const summary = report.summary || {};
  const prep = report.preparation || {};
  const completed = Number(summary.total_requests || 0);
  const remaining = Math.max(0, Number(plannedTotal || 0) - completed);
  const latencyObserved = (report.requests || []).some((request) => request.dispatched_at && request.completed_at);
  const metrics = [
    ["Total requests", number(plannedTotal)], ["Completed", number(completed)],
    ["Successful", number(summary.successful_requests)], ["Failed", number(summary.failed_requests)],
    ["Remaining", number(remaining)], ["DNS resolution", ms(prep.dns_resolution_duration_ns)],
    ["TCP connection", ms(prep.tcp_connect_duration_ns)], ["TLS handshake", ms(prep.tls_handshake_duration_ns)],
    ["Reused connections", number(summary.connection_reuse_count)], ["New connections", number(summary.new_connections_during_execution)],
    ["Prepared connections used", number(summary.prepared_connections_used)],
    ["Average latency", measuredMS(summary.average_latency_ns, latencyObserved)], ["Minimum latency", measuredMS(summary.min_latency_ns, latencyObserved)],
    ["Maximum latency", measuredMS(summary.max_latency_ns, latencyObserved)], ["P50 latency", measuredMS(summary.p50_latency_ns, latencyObserved)],
    ["P95 latency", measuredMS(summary.p95_latency_ns, latencyObserved)], ["P99 latency", measuredMS(summary.p99_latency_ns, latencyObserved)],
    ["Average dispatch jitter", measuredMS(summary.average_dispatch_jitter_ns, latencyObserved)], ["Min / max jitter", measuredMS(summary.min_dispatch_jitter_ns, latencyObserved) + " / " + measuredMS(summary.max_dispatch_jitter_ns, latencyObserved)],
    ["Total execution time", report.finished_at && report.started_at ? Math.max(0, Date.parse(report.finished_at) - Date.parse(report.started_at)).toFixed(2) + " ms" : "—"]
  ];
  const grid = document.querySelector("#metric-grid");
  grid.replaceChildren(...metrics.map(([label, value]) => {
    const card = document.createElement("div");
    card.className = "metric-card";
    const name = document.createElement("span"); name.textContent = label;
    const result = document.createElement("strong"); result.textContent = value;
    card.append(name, result);
    return card;
  }));
  document.querySelector("#result-protocol").textContent = prep.negotiated_protocol ? "Negotiated " + prep.negotiated_protocol : "";
  const statusCounts = new Map();
  for (const request of report.requests || []) {
    if (request.status_code) statusCounts.set(request.status_code, (statusCounts.get(request.status_code) || 0) + 1);
  }
  const distribution = Array.from(statusCounts.entries()).sort((a, b) => a[0] - b[0]).map(([code, count]) => code + ": " + count).join(" · ");
  document.querySelector("#status-distribution").textContent = distribution || "No HTTP responses were recorded.";
  const body = document.querySelector("#request-rows");
  const requestItems = report.requests || [];
  document.querySelector("#request-count").textContent = requestItems.length + " recorded";
  const rows = requestItems.map((request) => {
    const row = document.createElement("tr");
    addCell(row, request.index ?? "—");
    addCell(row, request.batch ?? "—");
    const status = request.status_code ? String(request.status_code) : "—";
    addCell(row, status, "tag " + (request.error ? "bad" : (request.status_code >= 200 && request.status_code < 400 ? "good" : "")));
    addCell(row, request.latency_ns ? ms(request.latency_ns) : "—");
    addCell(row, request.connection_reused ? "Reused" : (request.prepared_connection ? "Prepared" : "New / unknown"));
    addCell(row, request.error || "—", request.error ? "error-cell" : "");
    return row;
  });
  body.replaceChildren(...rows);
}

function addCell(row, value, className = "") {
  const cell = document.createElement("td");
  if (className) cell.className = className;
  cell.textContent = String(value);
  row.append(cell);
}

function number(value) { return Number(value || 0).toLocaleString(); }
function ms(value) { return (Number(value || 0) / 1e6).toFixed(2) + " ms"; }
function measuredMS(value, observed) { return observed ? ms(value) : "—"; }
