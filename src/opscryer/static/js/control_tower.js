/* SPDX-License-Identifier: Apache-2.0 */
/* Interactive Control Tower modal window for live traffic, leases, and fail-closed job controls */

import {
  fetchControlTowerOverview,
  setControlTowerJobState,
  triggerControlTowerJob,
} from "./api.js";

let latestOverview = { summary: {}, jobs: [], leases: [], runs: [] };
let confirmingJobId = "";
let stateFilter = "all";
let initialized = false;

function el(tag, className = "", text = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== "") node.textContent = text;
  return node;
}

function formatTier(raw) {
  const map = {
    tier0_deterministic: "T0 Det",
    tier1_local_gpu: "T1 Local",
    tier2_cheap_frontier: "T2 Fast",
    tier3_high_frontier: "T3 Deep",
  };
  return map[raw] || raw || "unknown";
}

function formatTime(raw) {
  if (!raw) return "-";
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return String(raw);
  return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function formatStatusClass(status) {
  if (status === "blocked" || status === "failed") return "ct-badge ct-badge-err";
  if (status === "paused") return "ct-badge ct-badge-warn";
  if (status === "succeeded" || status === "resumed" || status === "dry_run") return "ct-badge ct-badge-ok";
  return "ct-badge ct-badge-info";
}

function setActionStatus(message, isError = false) {
  const statusEl = document.getElementById("ct-action-status");
  if (!statusEl) return;
  statusEl.textContent = message;
  statusEl.classList.toggle("ct-status-err", Boolean(isError));
}

function renderKpis(summary = {}) {
  const grid = document.getElementById("ct-kpi-grid");
  if (!grid) return;
  const blocked = Number(summary.blocked_runs ?? 0);
  const failed = Number(summary.failed_runs ?? 0);
  const hasAlert = blocked > 0 || failed > 0;
  const items = [
    ["Jobs", `${summary.enabled_jobs ?? 0} / ${summary.total_jobs ?? 0}`, `${summary.suspended_jobs ?? 0} paused`, "ct-kpi-accent-sky"],
    ["Active Leases", String(summary.active_leases ?? 0), "disjoint scopes", ""],
    ["T0 Resolved", String(summary.tier0_resolved ?? 0), "0 LLM tokens", "ct-kpi-accent-emerald"],
    ["T1 Local", String(summary.tier1_local_runs ?? 0), `${summary.total_local_tokens ?? 0} tok`, ""],
    ["Cloud Esc.", String(summary.cloud_escalations ?? 0), `$${Number(summary.total_usd ?? 0).toFixed(4)}`, ""],
    ["Blocked / Fail", `${blocked} / ${failed}`, `${summary.runs_total ?? 0} total`, hasAlert ? "ct-kpi-accent-alert" : ""],
  ];
  grid.replaceChildren(
    ...items.map(([label, value, sub, accentClass]) => {
      const card = el("div", `ct-kpi-card${accentClass ? ` ${accentClass}` : ""}`);
      card.append(el("div", "ct-kpi-label", label), el("div", "ct-kpi-value", value), el("div", "ct-kpi-sub", sub));
      return card;
    }),
  );
}

function renderLeases(leases = []) {
  const box = document.getElementById("ct-leases-list");
  if (!box) return;
  if (!leases.length) {
    const empty = el("div", "ct-leases-empty");
    empty.append(el("span", "ct-dot-ok"), el("span", "", "0 active — all worktree scopes clear"));
    box.replaceChildren(empty);
    return;
  }
  box.replaceChildren(
    ...leases.map((lease) => {
      const scopes = Array.isArray(lease.scopes) ? lease.scopes.join(", ") : "";
      const pill = el("div", "ct-lease-pill");
      pill.append(
        el("strong", "", `${lease.repo || "repo"}/${lease.slug || "lease"}`),
        el("span", "ct-lease-meta", ` · ${lease.owner || "owner"} · ${scopes || "all"}`),
      );
      return pill;
    }),
  );
}

function matchesSearch(haystack, query) {
  if (!query) return true;
  return haystack.toLowerCase().includes(query);
}

function syncStateButtons() {
  const pairs = [
    ["ct-state-all", "all"],
    ["ct-state-enabled", "enabled"],
    ["ct-state-paused", "paused"],
  ];
  for (const [id, key] of pairs) {
    const btn = document.getElementById(id);
    if (!btn) continue;
    const active = stateFilter === key;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-pressed", active ? "true" : "false");
  }
}

async function handleTrigger(jobId, dryRun) {
  try {
    setActionStatus(`${dryRun ? "Dry-running" : "Queuing"} ${jobId}...`);
    const res = await triggerControlTowerJob(jobId, { dryRun });
    confirmingJobId = "";
    const status = res?.run?.status || (dryRun ? "dry_run" : "queued");
    setActionStatus(`${jobId}: ${status} (${res?.run?.run_id || "recorded"})`);
    await refreshControlTower();
  } catch (err) {
    confirmingJobId = "";
    setActionStatus(`${jobId} blocked: ${err.message}`, true);
    await refreshControlTower();
  }
}

async function handleToggleEnabled(job) {
  const nextEnabled = !job.enabled;
  try {
    setActionStatus(`${nextEnabled ? "Resuming" : "Pausing"} ${job.id}...`);
    await setControlTowerJobState(job.id, nextEnabled);
    setActionStatus(`${job.id}: ${nextEnabled ? "resumed" : "paused"}`);
    await refreshControlTower();
  } catch (err) {
    setActionStatus(`State update failed for ${job.id}: ${err.message}`, true);
  }
}

function renderJobs(jobs = []) {
  const tbody = document.getElementById("ct-jobs-tbody");
  const countBadge = document.getElementById("ct-jobs-count");
  if (!tbody) return;
  const query = (document.getElementById("ct-search-input")?.value || "").trim().toLowerCase();
  const tierFilter = (document.getElementById("ct-tier-filter")?.value || "").trim();

  const visible = jobs.filter((job) => {
    if (stateFilter === "enabled" && !job.enabled) return false;
    if (stateFilter === "paused" && job.enabled) return false;
    const tp = job.tier_policy || {};
    if (tierFilter && tp.start_tier !== tierFilter && tp.max_tier !== tierFilter) return false;
    const text = `${job.id} ${job.description || ""} ${job.owner || ""} ${job.repo || ""} ${job.harness?.preferred || ""}`;
    return matchesSearch(text, query);
  });

  if (countBadge) countBadge.textContent = `${visible.length} / ${jobs.length}`;

  if (!visible.length) {
    const row = el("tr");
    const cell = el("td", "muted-text", "No registered jobs match the current filter.");
    cell.colSpan = 6;
    row.append(cell);
    tbody.replaceChildren(row);
    return;
  }

  tbody.replaceChildren(
    ...visible.map((job) => {
      const tr = el("tr");
      const tp = job.tier_policy || {};
      const th = el("th", "ct-row-head", job.id);
      th.scope = "row";
      if (job.description) th.title = job.description;

      const tdSched = el("td", "ct-mono", job.schedule || "-");
      const egressTag = tp.allow_cloud_egress ? "cloud ok" : "local only";
      const tdTier = el("td", "", `${formatTier(tp.start_tier)} → ${formatTier(tp.max_tier)} (${egressTag})`);
      const tdHarness = el("td", "ct-mono", job.harness?.preferred || "-");

      const tdState = el("td");
      tdState.append(el("span", formatStatusClass(job.enabled ? "succeeded" : "paused"), job.enabled ? "enabled" : "paused"));

      const tdCtrl = el("td", "ct-actions-cell");
      const btnDry = el("button", "ct-btn ct-btn-ghost", "Dry Run");
      btnDry.type = "button";
      btnDry.addEventListener("click", () => handleTrigger(job.id, true));
      tdCtrl.append(btnDry);

      if (confirmingJobId === job.id) {
        const btnConfirm = el("button", "ct-btn ct-btn-confirm", "Confirm Run");
        btnConfirm.type = "button";
        btnConfirm.addEventListener("click", () => handleTrigger(job.id, false));
        const btnCancel = el("button", "ct-btn ct-btn-ghost", "Cancel");
        btnCancel.type = "button";
        btnCancel.addEventListener("click", () => {
          confirmingJobId = "";
          renderJobs(latestOverview.jobs || []);
        });
        tdCtrl.append(btnConfirm, btnCancel);
      } else {
        const btnRun = el("button", "ct-btn ct-btn-run", "Run Now");
        btnRun.type = "button";
        btnRun.addEventListener("click", () => {
          confirmingJobId = job.id;
          renderJobs(latestOverview.jobs || []);
        });
        tdCtrl.append(btnRun);
      }

      const btnToggle = el("button", job.enabled ? "ct-btn ct-btn-pause" : "ct-btn ct-btn-resume", job.enabled ? "Pause" : "Resume");
      btnToggle.type = "button";
      btnToggle.addEventListener("click", () => handleToggleEnabled(job));
      tdCtrl.append(btnToggle);

      tr.append(th, tdSched, tdTier, tdHarness, tdState, tdCtrl);
      return tr;
    }),
  );
}

function renderRuns(runs = []) {
  const tbody = document.getElementById("ct-runs-tbody");
  const countBadge = document.getElementById("ct-runs-count");
  if (!tbody) return;
  const query = (document.getElementById("ct-search-input")?.value || "").trim().toLowerCase();
  const visible = runs.filter((run) => {
    const text = `${run.job_id} ${run.status} ${run.harness} ${run.model} ${run.reason || ""}`;
    return matchesSearch(text, query);
  });

  if (countBadge) countBadge.textContent = `${visible.length} event${visible.length === 1 ? "" : "s"}`;

  if (!visible.length) {
    const row = el("tr");
    const cell = el("td", "muted-text", "No Control Tower traffic recorded yet.");
    cell.colSpan = 7;
    row.append(cell);
    tbody.replaceChildren(row);
    return;
  }

  tbody.replaceChildren(
    ...visible.map((run) => {
      const tr = el("tr");
      const tdTime = el("td", "ct-mono ct-time-cell", formatTime(run.timestamp));
      if (run.timestamp) tdTime.title = String(run.timestamp);
      const th = el("th", "ct-row-head", run.job_id || "unknown");
      th.scope = "row";
      const tdStatus = el("td");
      tdStatus.append(el("span", formatStatusClass(run.status), run.status || "queued"));
      const tdTier = el("td", "", formatTier(run.tier));
      const tdHarness = el("td", "ct-mono", `${run.harness || "-"} / ${run.model || "-"}`);
      const tokText = `${run.local_tokens ?? 0}L / ${run.cloud_tokens ?? 0}C · $${Number(run.usd_cost ?? 0).toFixed(4)}`;
      const tdCost = el("td", "ct-mono ct-num", tokText);
      const reasonText = run.reason || "-";
      const tdReason = el("td", "ct-reason-cell", reasonText);
      tdReason.title = reasonText;
      tr.append(tdTime, th, tdStatus, tdTier, tdHarness, tdCost, tdReason);
      return tr;
    }),
  );
}

function renderAll() {
  renderKpis(latestOverview.summary || {});
  renderLeases(latestOverview.leases || []);
  renderJobs(latestOverview.jobs || []);
  renderRuns(latestOverview.runs || []);
}

export async function refreshControlTower() {
  const badge = document.getElementById("ct-live-badge");
  const tier = (document.getElementById("ct-tier-filter")?.value || "").trim();
  const status = (document.getElementById("ct-status-filter")?.value || "").trim();
  if (badge) badge.textContent = "Syncing";
  try {
    latestOverview = await fetchControlTowerOverview({ tier, status, limit: 100 });
    renderAll();
    const totalEvents = Number(latestOverview.summary?.runs_total ?? 0);
    if (badge) badge.textContent = `${totalEvents} event${totalEvents === 1 ? "" : "s"}`;
  } catch (err) {
    if (badge) badge.textContent = "Error";
    setActionStatus(`Failed to load Control Tower: ${err.message}`, true);
  }
}

export function refreshControlTowerIfOpen() {
  const dialog = document.getElementById("dialog-control-tower");
  if (dialog && dialog.open) {
    refreshControlTower().catch(() => {});
  }
}

function wireLightDismissFallback(dialog) {
  /* Fallback for browsers without <dialog closedby="any"> support (e.g., Safari). */
  if ("closedBy" in HTMLDialogElement.prototype) return;
  const outside = (e) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  let pressedOutside = false;
  dialog.addEventListener("pointerdown", (e) => { pressedOutside = outside(e); });
  dialog.addEventListener("pointerup", (e) => {
    if (pressedOutside && outside(e)) dialog.close();
  });
}

export function initControlTower() {
  if (initialized) return;
  const dialog = document.getElementById("dialog-control-tower");
  const btnOpen = document.getElementById("btn-control-tower");
  const btnClose = document.getElementById("btn-close-control-tower");
  const btnRefresh = document.getElementById("btn-ct-refresh");
  if (!dialog || !btnOpen) return;

  initialized = true;
  wireLightDismissFallback(dialog);

  btnOpen.addEventListener("click", () => {
    renderAll();
    if (!dialog.open) dialog.showModal();
    refreshControlTower();
  });
  btnClose?.addEventListener("click", () => dialog.close());
  btnRefresh?.addEventListener("click", () => refreshControlTower());
  dialog.addEventListener("close", () => {
    confirmingJobId = "";
    dialog.returnValue = "";
  });

  document.getElementById("ct-state-all")?.addEventListener("click", () => {
    stateFilter = "all";
    syncStateButtons();
    renderJobs(latestOverview.jobs || []);
  });
  document.getElementById("ct-state-enabled")?.addEventListener("click", () => {
    stateFilter = "enabled";
    syncStateButtons();
    renderJobs(latestOverview.jobs || []);
  });
  document.getElementById("ct-state-paused")?.addEventListener("click", () => {
    stateFilter = "paused";
    syncStateButtons();
    renderJobs(latestOverview.jobs || []);
  });

  document.getElementById("ct-search-input")?.addEventListener("input", () => renderAll());
  document.getElementById("ct-tier-filter")?.addEventListener("change", () => refreshControlTower());
  document.getElementById("ct-status-filter")?.addEventListener("change", () => refreshControlTower());
}
