"use strict";

const byId = (id) => document.getElementById(id);
const results = byId("fleet-results");
const refreshButton = byId("fleet-refresh");
const search = byId("fleet-search");
const filter = byId("fleet-filter");
const freshness = byId("fleet-freshness");
const updated = byId("fleet-updated");
const statusLabels = { reachable: "Reachable", stale: "Stale snapshot", unavailable: "Unavailable" };
const tones = { reachable: "good", stale: "warning", unavailable: "error" };
const exactTime = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "medium" });
const shortTime = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
const names = new Intl.Collator("en", { numeric: true, sensitivity: "base" });
let watchers;
let renderedData;
let timer;
let refreshing = false;
let state = "loading";

function node(tag, value, className) {
  const element = document.createElement(tag);
  if (value != null) element.textContent = value;
  if (className) element.className = className;
  return element;
}

function setText(element, value) {
  if (element.textContent !== value) element.textContent = value;
}

function statusFor(watcher) {
  if (watcher.reachable === true && watcher.has_snapshot === true) return "reachable";
  return watcher.has_snapshot === true ? "stale" : "unavailable";
}

function relativeTimeLabel(date) {
  const seconds = Math.max(0, Math.floor((Date.now() - date) / 1000));
  const units = [[86400, "day"], [3600, "hour"], [60, "minute"]];
  const unit = units.find(([size]) => seconds >= size);
  return unit ? shortTime.format(-Math.floor(seconds / unit[0]), unit[1]) : "Just now";
}

function updateRelativeTime(time, date) {
  const label = relativeTimeLabel(date);
  setText(time, label);
  time.setAttribute("aria-label", label + " · " + time.title);
}

function relativeTime(value) {
  const date = typeof value === "number" && value > 0 ? new Date(value * 1000) : null;
  if (!date || !Number.isFinite(date.valueOf())) return node("span", "Never", "muted");
  const time = node("time");
  time.dateTime = date.toISOString();
  time.title = exactTime.format(date);
  updateRelativeTime(time, date);
  return time;
}

function renderWatcher(watcher) {
  const row = node("tr");
  const identity = node("th");
  identity.scope = "row";
  const name = watcher.name || watcher.id;
  const link = node("a", name, "watcher-link");
  link.href = "/watchers/" + encodeURIComponent(watcher.id) + "/";
  link.dataset.watcherId = watcher.id;
  const arrow = node("span", "›", "row-arrow");
  arrow.setAttribute("aria-hidden", "true");
  link.append(arrow);
  identity.append(link);
  if (name !== watcher.id) identity.append(node("code", watcher.id, "watcher-detail-id"));

  const status = statusFor(watcher);
  const statusCell = node("td");
  const badge = node("span", statusLabels[status], "chip");
  badge.dataset.tone = tones[status];
  statusCell.append(badge);
  if (watcher.route_issues > 0) {
    const issues = watcher.route_issues === 1 ? "1 route issue" : watcher.route_issues + " route issues";
    statusCell.append(node("span", issues, "route-issue-count"));
  } else if (watcher.degraded === true) {
    statusCell.append(node("span", "Watcher degraded", "route-issue-count"));
  }
  const seen = node("td", null, "fleet-last-seen");
  seen.append(relativeTime(watcher.last_seen));
  row.append(identity, statusCell, seen);
  return row;
}

function showEmpty(title, description, canReset = false) {
  setText(byId("fleet-empty-title"), title);
  setText(byId("fleet-empty-detail"), description);
  byId("fleet-reset").hidden = !canReset;
}

function renderFleet() {
  const query = search.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const selection = filter.value;
  const counts = { reachable: 0, stale: 0, unavailable: 0 };
  const filtered = [];
  for (const watcher of watchers || []) {
    const status = statusFor(watcher);
    counts[status]++;
    const name = [watcher.name, watcher.id].join(" ").toLowerCase();
    const matchesStatus = selection === "attention"
      ? status !== "reachable" || watcher.route_issues > 0 || watcher.degraded === true
      : selection === "all" || selection === status;
    if (matchesStatus && query.every((term) => name.includes(term))) {
      filtered.push(watcher);
    }
  }

  for (const [key, count] of Object.entries({ total: watchers?.length, ...counts })) {
    setText(byId("fleet-" + key), watchers ? String(count) : "—");
  }
  setText(byId("fleet-count"), watchers?.length ? filtered.length + " of " + watchers.length + " shown" : "");

  byId("fleet-empty").hidden = filtered.length !== 0;
  byId("fleet-table-data").hidden = filtered.length === 0;
  if (!filtered.length) {
    if (!watchers && state === "loading") showEmpty("Loading watcher list…", "Waiting for a response from the fleet.");
    else if (!watchers) showEmpty("Watcher list unavailable", "Use Refresh to try again.");
    else if (watchers.length) showEmpty("No matching watchers", "Try another name, watcher ID or status.", true);
    else showEmpty("No watchers have reported yet", "New registrations appear here once discovered.");
  }

  const focused = document.activeElement?.dataset.watcherId;
  const rows = filtered.map(renderWatcher);
  results.replaceChildren(...rows);
  if (focused) {
    const match = rows.map((row) => row.querySelector("a")).find((link) => link.dataset.watcherId === focused);
    (match || search).focus({ preventScroll: true });
  }
}

function showStatus(label, tone, notice = "") {
  setText(freshness, label);
  freshness.dataset.tone = tone;
  const message = byId("fleet-notice");
  message.hidden = !notice;
  setText(message, notice);
}

async function refreshFleet() {
  if (refreshing) return;
  window.clearTimeout(timer);
  refreshing = true;
  refreshButton.setAttribute("aria-disabled", "true");
  let status;
  try {
    const response = await fetch("/api/fleet", {
      cache: "no-store",
      credentials: "same-origin",
      signal: AbortSignal.timeout(4500),
    });
    status = response.status;
    if (!response.ok) throw new Error("Fleet endpoint unavailable");
    const payload = await response.json();
    if (!Array.isArray(payload.watchers)) throw new Error("Invalid fleet payload");
    const sorted = payload.watchers.filter((watcher) => watcher && typeof watcher.id === "string");
    sorted.sort((a, b) => names.compare(a.name || a.id, b.name || b.id) || names.compare(a.id, b.id));
    const signature = JSON.stringify(sorted);
    const needsRender = signature !== renderedData || state !== "current";
    state = "current";
    watchers = sorted;
    renderedData = signature;
    if (needsRender) renderFleet();
    else for (const time of results.querySelectorAll("time")) updateRelativeTime(time, new Date(time.dateTime));
    const now = new Date();
    updated.dateTime = now.toISOString();
    updated.textContent = "Checked " + exactTime.format(now);
    updated.hidden = false;
    showStatus("Up to date", "good");
  } catch {
    const hadData = watchers !== undefined;
    const restricted = [401, 403, 404, 503].includes(status);
    if (restricted) {
      watchers = undefined;
      renderedData = undefined;
      updated.hidden = true;
    }
    const previousState = state;
    state = "unavailable";
    if (previousState !== state || (hadData && !watchers)) renderFleet();
    if (status === 503) {
      showStatus("Fleet unavailable", "warning", "Waiting for an active watcher to serve the fleet dashboard. Refreshes will continue.");
    } else if (status === 401 || status === 403) {
      showStatus("Access denied", "error", "The fleet endpoint denied access. Reload the page to sign in again.");
    } else if (watchers) {
      showStatus("Refresh failed", "warning", "Showing watcher information from the last successful refresh.");
    } else {
      showStatus("Fleet unavailable", "error", "The watcher list could not be loaded. Refreshes will continue.");
    }
  } finally {
    byId("fleet-list").setAttribute("aria-busy", "false");
    refreshButton.removeAttribute("aria-disabled");
    refreshing = false;
    timer = window.setTimeout(refreshFleet, 5000);
  }
}

search.addEventListener("input", renderFleet);
filter.addEventListener("change", renderFleet);
refreshButton.addEventListener("click", refreshFleet);
byId("fleet-reset").addEventListener("click", () => {
  search.value = "";
  filter.value = "all";
  renderFleet();
  search.focus();
});
refreshFleet();
