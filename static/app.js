// app.js — plain JS, no framework/build step.
// Polls the Flask API every 2s for capture status + overview data, and
// wires up the four panel buttons to their corresponding endpoints.

const POLL_INTERVAL_MS = 2000;

function el(id) { return document.getElementById(id); }

async function postJSON(url, formData) {
  const resp = await fetch(url, { method: "POST", body: formData });
  const data = await resp.json().catch(() => ({}));
  return { ok: resp.ok, status: resp.status, data };
}

async function getJSON(url) {
  const resp = await fetch(url);
  const data = await resp.json().catch(() => ({}));
  return { ok: resp.ok, status: resp.status, data };
}

// ---------------------------------------------------------------------
// 1. Capture Control
// ---------------------------------------------------------------------
async function startCapture() {
  el("capture-error").textContent = "";
  const form = new FormData();
  form.append("interface", el("interface").value || "eth0");
  const { ok, data } = await postJSON("/api/capture/start", form);
  if (!ok) el("capture-error").textContent = data.error || "Failed to start capture.";
  refreshCaptureStatus();
}

async function stopCapture() {
  el("capture-error").textContent = "";
  const { ok, data } = await postJSON("/api/capture/stop", new FormData());
  if (!ok) el("capture-error").textContent = data.error || "Failed to stop capture.";
  refreshCaptureStatus();
}

async function refreshCaptureStatus() {
  const { ok, data } = await getJSON("/api/capture/status");
  if (!ok) return;

  const badge = el("capture-status-badge");
  badge.textContent = data.status;
  badge.className = "status-badge" +
    (data.status === "Capturing..." ? " capturing" : data.status === "Stopped" ? " stopped" : "");

  const consoleEl = el("capture-output");
  const wasScrolledToBottom = consoleEl.scrollTop + consoleEl.clientHeight >= consoleEl.scrollHeight - 5;
  consoleEl.textContent = (data.output || []).join("\n");
  if (wasScrolledToBottom) consoleEl.scrollTop = consoleEl.scrollHeight;
}

// ---------------------------------------------------------------------
// 2. Feature Extraction
// ---------------------------------------------------------------------
async function runExtract() {
  el("extract-error").textContent = "";
  el("extract-output").textContent = "Running...";
  el("extract-files").innerHTML = "";

  const { ok, data } = await postJSON("/api/extract", new FormData());
  if (!ok) {
    el("extract-error").textContent = data.error || "Feature extraction failed.";
    el("extract-output").textContent = "";
    return;
  }

  el("extract-output").textContent = (data.stdout || "") + (data.stderr ? "\n" + data.stderr : "");
  if (!data.success) {
    el("extract-error").textContent = `Script exited with code ${data.returncode}.`;
  }

  const list = el("extract-files");
  if (data.combined_output_exists) {
    const li = document.createElement("li");
    li.innerHTML = `<span>Combined (all devices)</span><span class="muted">dns_features.csv</span>`;
    list.appendChild(li);
  }
}

// ---------------------------------------------------------------------
// 3. Feature Validation
// ---------------------------------------------------------------------
async function runValidate() {
  el("validate-error").textContent = "";
  el("validate-banner").className = "banner";
  el("validate-banner").textContent = "";
  el("validate-checks").innerHTML = "";

  const { ok, data } = await postJSON("/api/validate", new FormData());
  if (!ok) {
    el("validate-error").textContent = data.error || "Validation failed to run.";
    return;
  }

  const banner = el("validate-banner");
  if (data.overall_pass === true) {
    banner.className = "banner pass";
    banner.textContent = "ALL CHECKS PASSED";
  } else if (data.overall_pass === false) {
    banner.className = "banner fail";
    banner.textContent = "SOME CHECKS FAILED";
  } else {
    banner.className = "banner fail";
    banner.textContent = "Could not parse validator output — see raw output below.";
  }

  const list = el("validate-checks");
  (data.checks || []).forEach(c => {
    const li = document.createElement("li");
    li.innerHTML = `<span>${c.name}</span>
      <span class="badge ${c.status.toLowerCase()}">${c.status} (${c.ok_count}/${c.total_count})</span>`;
    list.appendChild(li);
  });

  if (data.raw_output && (data.checks || []).length === 0) {
    const li = document.createElement("li");
    li.innerHTML = `<pre class="console" style="width:100%">${data.raw_output}</pre>`;
    list.appendChild(li);
  }
}

// ---------------------------------------------------------------------
// 4. Live Monitoring / Overview
// ---------------------------------------------------------------------
async function refreshOverview() {
  const { ok, data } = await getJSON("/api/overview");
  if (!ok) return;

  el("stat-total-queries").textContent = data.total_queries ?? 0;

  const recentBody = document.querySelector("#recent-table tbody");
  recentBody.innerHTML = "";
  (data.recent_queries || []).forEach(r => {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td>${r.timestamp}</td><td>${r.src_ip}</td><td>${r.query_name}</td><td>${r.query_type}</td>`;
    recentBody.appendChild(tr);
  });

  const deviceBody = document.querySelector("#device-table tbody");
  deviceBody.innerHTML = "";
  (data.per_device || []).forEach(d => {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td>${d.ip}</td><td>${d.query_count}</td>` +
      `<td>${d.avg_query_length ?? "—"}</td><td>${d.avg_subdomain_entropy ?? "—"}</td>`;
    deviceBody.appendChild(tr);
  });
}

// ---------------------------------------------------------------------
// Wiring + polling loop
// ---------------------------------------------------------------------
el("btn-start-capture").addEventListener("click", startCapture);
el("btn-stop-capture").addEventListener("click", stopCapture);
el("btn-extract").addEventListener("click", runExtract);
el("btn-validate").addEventListener("click", runValidate);

function pollAll() {
  refreshCaptureStatus();
  refreshOverview();
}

pollAll();
setInterval(pollAll, POLL_INTERVAL_MS);
