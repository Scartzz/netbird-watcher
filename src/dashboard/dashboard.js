"use strict";

const byId = (id) => document.getElementById(id);
const fleetDetail = window.location.pathname.startsWith("/watchers/");
const unknown = "Unknown";
const dateFormat = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "medium" });
const statusNames = {
  active: "Active",
  pending: "Pending",
  rejected: "Rejected",
  errors: "Error",
  unknown,
};
const publishedModes = { http: "HTTPS", tls: "TLS", tcp: "TCP", udp: "UDP" };
const accessNames = { public: "Public", sso: "SSO", oidc: "SSO", basic: "Basic Auth", pin: "PIN", private: "NetBird only" };

const expandedRoutes = new Set();
const refreshButton = byId("snapshot-refresh");
let snapshot;
let previousPayload;
let timer;
let refreshing = false;
let viewState = "loading";

function node(tag, value, className) {
  const element = document.createElement(tag);
  if (value != null) element.textContent = value;
  if (className) element.className = className;
  return element;
}

function setText(element, value) {
  if (element.textContent !== value) element.textContent = value;
}

function text(value) {
  return value == null || value === "" ? unknown : String(value);
}

function connection(connected) {
  if (connected === true) return "Connected";
  if (connected === false) return "Disconnected";
  return unknown;
}

function statusChip(label, tone) {
  const chip = node("span", label, "chip");
  chip.dataset.tone = tone;
  return chip;
}

function availability(available) {
  if (available === true) return "Available";
  if (available === false) return "Unavailable";
  return unknown;
}

function timestamp(value) {
  if (!value) return unknown;
  const date = new Date(/^\d+$/.test(value) ? Number(value) * 1000 : value);
  return Number.isNaN(date.valueOf()) ? text(value) : dateFormat.format(date);
}

function facts(element, entries) {
  element.replaceChildren(...entries.map(([label, value]) => {
    const wrapper = node("div");
    wrapper.append(node("dt", label), node("dd", text(value)));
    return wrapper;
  }));
}

function routeStatus(route) {
  const desired = route.desired_status?.toLowerCase();
  const observed = route.observed_status?.toLowerCase();
  if (["rejected", "unsupported", "conflict"].includes(desired) || observed === "conflict") return "rejected";
  if (["error", "failed", "blocked", "degraded"].includes(observed) || desired === "error") return "errors";
  if (["active", "ready", "enabled", "applied"].includes(observed)) return "active";
  if (desired || observed) return "pending";
  return "unknown";
}

function routeTarget(route) {
  if (!route.backend_ip || !route.backend_port) return unknown;
  const address = route.backend_ip.includes(":") ? "[" + route.backend_ip + "]" : route.backend_ip;
  return (route.protocol || "http") + "://" + address + ":" + route.backend_port;
}

function routeKey(route) {
  return JSON.stringify([route.route_id, route.project, route.router, route.domain, route.path]);
}

function renderRoute(route) {
  const detail = node("details");
  detail.dataset.key = routeKey(route);
  detail.open = expandedRoutes.has(detail.dataset.key);
  detail.addEventListener("toggle", () => {
    if (!detail.isConnected) return;
    if (detail.open) expandedRoutes.add(detail.dataset.key);
    else expandedRoutes.delete(detail.dataset.key);
  });
  const summary = node("summary");
  const status = routeStatus(route);
  const indicator = statusChip(statusNames[status], { active: "good", pending: "warning", rejected: "neutral", errors: "error" }[status] || "");
  const rawListenPort = route.tcp_listen_port ?? route.udp_listen_port;
  const proxyProtocolV2 = route.tls_ppv2 ?? route.tcp_ppv2;
  const endpoint = rawListenPort ? ":" + rawListenPort : (route.proxy_mode === "tls" ? "" : (route.path || "/"));
  const primary = node("span", null, "route-primary");
  const title = route.domain ? route.domain + endpoint : text(route.router);
  const name = node("span", title, "route-name");
  name.title = title;
  primary.append(name);
  const context = [route.project, route.router, route.service].filter(Boolean).join(" / ");
  if (context) primary.append(node("span", context, "route-context muted"));
  const modeName = publishedModes[route.proxy_mode];
  const accessName = accessNames[route.access];
  const mobileMetadata = [modeName, accessName].filter(Boolean).join(" · ");
  if (mobileMetadata) primary.append(node("span", mobileMetadata, "route-secondary"));
  const chevron = node("span", null, "route-chevron");
  chevron.setAttribute("aria-hidden", "true");
  summary.append(
    primary,
    node("span", modeName || "—", "route-mode"),
    node("span", accessName || "—", "route-access"),
    indicator,
    chevron,
  );
  detail.append(summary);

  const definition = node("dl", null, "facts");
  facts(definition, [
    ["Route ID", route.route_id],
    ["Project", route.project],
    ["Router", route.router],
    ["Service", route.service],
    ["NetBird service ID", route.netbird_service_id],
    ["NetBird proxy cluster", route.proxy_cluster],
    ["Proxy mode", route.proxy_mode === "tls" ? "TLS passthrough" : publishedModes[route.proxy_mode]],
    ["PROXY Protocol v2", proxyProtocolV2 == null ? null : proxyProtocolV2 ? "Enabled" : "Disabled"],
    ["Public port", route.tls_external_port],
    ["NetBird proxy listen port", rawListenPort ?? route.tls_listen_port],
    ["Hostname", route.domain],
    ["Path", rawListenPort || route.proxy_mode === "tls" ? null : route.path],
    ["Access", accessNames[route.access] || route.access],
    ["Path forwarding", route.path_rewrite],
    ["Target access", ({ inherit: "Use service authentication", bypass: "Bypass authentication", block: "Block access" })[route.target_access_action]],
    ["Container", route.container_id],
    ["Backend", routeTarget(route)],
    ["Backend certificate verification", route.protocol === "https" && route.skip_tls_verify != null
      ? (route.skip_tls_verify ? "Skipped" : "Enabled")
      : null],
    ["Desired state", route.desired_status],
    ["Observed state", route.observed_status],
    ["Pass Host header", route.pass_host_header == null ? null : route.pass_host_header ? "Yes" : "No"],
    ["Rewrite redirects", route.rewrite_redirects == null ? null : route.rewrite_redirects ? "Enabled" : "Disabled"],
    ["Reason", route.reason],
  ].filter(([, value]) => value != null && value !== ""));
  detail.append(definition);

  const restrictions = route.access_restrictions;
  if (restrictions && typeof restrictions === "object") {
    const knownRules = {
      allowed_cidrs: "Allowed IP ranges",
      blocked_cidrs: "Blocked IP ranges",
      allowed_countries: "Allowed countries",
      blocked_countries: "Blocked countries",
    };
    const entries = [];
    for (const [key, label] of Object.entries(knownRules)) {
      if (!Array.isArray(restrictions[key])) continue;
      const values = restrictions[key].filter((value) => typeof value === "string");
      if (values.length) entries.push([label, values.join(", ")]);
    }
    const crowdsecMode = { observe: "Observe", enforce: "Enforce" }[restrictions.crowdsec_mode];
    if (crowdsecMode) entries.push(["CrowdSec", crowdsecMode]);
    if (entries.length) {
      const block = node("section", null, "route-restrictions");
      const list = node("dl", null, "facts");
      facts(list, entries);
      block.append(node("h3", "Access restrictions"), list);
      detail.append(block);
    }
  }

  const labels = Object.entries(route.labels || {});
  if (labels.length) {
    const block = node("div", null, "decision");
    const list = node("ul");
    for (const [label, value] of labels) {
      const item = node("li");
      item.append(node("code", label + "=" + value));
      list.append(item);
    }
    block.append(node("p", "Labels used for routing", "muted"), list);
    detail.append(block);
  }
  return detail;
}

function emptyTable(rowCount, message) {
  const row = node("tr");
  const cell = node("td", message, "muted");
  cell.colSpan = rowCount;
  row.append(cell);
  return row;
}

function tableRow(values) {
  const row = node("tr");
  for (const value of values) {
    const cell = node("td");
    if (value instanceof HTMLElement) cell.append(value);
    else cell.textContent = text(value);
    row.append(cell);
  }
  return row;
}

function renderRoutes() {
  const query = byId("route-search").value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const filter = byId("route-filter").value;
  const list = byId("route-results");
  for (const detail of list.querySelectorAll("details")) {
    if (detail.open) expandedRoutes.add(detail.dataset.key);
    else expandedRoutes.delete(detail.dataset.key);
  }
  const focusKey = document.activeElement?.closest("#route-results details")?.dataset.key;
  const all = snapshot?.routes || [];
  const found = all.filter((route) => {
    const context = [route.project, route.router, route.domain, route.path, route.service, route.route_id].join(" ").toLowerCase();
    return query.every((term) => context.includes(term)) && (filter === "all" || routeStatus(route) === filter);
  });
  setText(byId("route-count"), all.length ? found.length + " of " + all.length + " shown" : "");
  byId("route-reset").hidden = !query.length && filter === "all";
  const rendered = found.map(renderRoute);
  let fallback = "Route data is unavailable.";
  if (viewState === "loading") fallback = "Loading routes…";
  else if (snapshot?.watcher?.has_snapshot !== false && snapshot) {
    fallback = all.length ? "No routes match the current filters." : "No routes in this snapshot.";
  }
  list.replaceChildren(...(rendered.length ? rendered : [node("p", fallback, "empty")]));
  if (focusKey) {
    const matched = rendered.find((detail) => detail.dataset.key === focusKey)?.querySelector("summary");
    (matched || byId("route-search")).focus({ preventScroll: true });
  }
}

function render() {
  const status = snapshot?.status || {};
  const watcher = snapshot?.watcher;
  const hasData = Boolean(snapshot && watcher?.has_snapshot !== false);
  const counts = { active: 0, pending: 0, rejected: 0, errors: 0, unknown: 0 };
  for (const route of snapshot?.routes || []) counts[routeStatus(route)]++;
  for (const key of ["active", "pending", "rejected", "errors"]) {
    setText(byId("count-" + key), hasData ? String(counts[key]) : "—");
  }
  const watcherName = watcher?.name;
  const watcherId = watcher?.id || status.watcher_id;
  setText(byId("overview-title"), watcherName && watcherName !== watcherId ? watcherName : "Watcher overview");
  setText(byId("watcher-id"), watcherId || "");
  byId("watcher-identity").hidden = !watcherId;
  document.title = watcherName && watcherName !== watcherId ? watcherName + " · NetBird Watcher" : "Watcher overview · NetBird Watcher";
  byId("watcher-details").hidden = !hasData;
  byId("peer-details").hidden = !hasData;
  if (hasData) {
    facts(byId("watcher-details"), [
      ["Watcher state", status.state],
      ["Docker availability", availability(status.docker_available)],
      ["Last Docker inventory", timestamp(status.last_inventory_at)],
      ["NetBird API availability", availability(status.netbird_available)],
      ["Last NetBird API read", timestamp(status.last_netbird_at)],
      ["Last completed reconciliation", timestamp(status.last_reconcile_at)],
      ...(watcher ? [["Last seen by fleet", timestamp(watcher.last_seen)]] : []),
    ]);
    facts(byId("peer-details"), [
      ["Local peer ID", status.peer_id],
      ["Local overlay IP", status.overlay_ip],
      ["Local peer", connection(status.peer_connected)],
      ["Management", connection(status.management_connected)],
      ["Last peer snapshot", timestamp(status.last_peer_at)],
    ]);
  } else {
    byId("watcher-details").replaceChildren();
    byId("peer-details").replaceChildren();
  }
  const peers = (snapshot?.peers || []).map((peer) => tableRow([
    peer.name,
    peer.ip,
    statusChip(connection(peer.connected), peer.connected === true ? "good" : peer.connected === false ? "warning" : ""),
    peer.connection_type,
  ]));
  const peerPlaceholder = hasData ? "No peers in this snapshot."
    : viewState === "loading" ? "Loading peers…" : "Peer data is unavailable.";
  byId("peer-results").replaceChildren(...(peers.length ? peers : [emptyTable(4, peerPlaceholder)]));
  const events = (snapshot?.events || []).map((event) => {
    const target = [event.old_target, event.new_target].filter(Boolean).join(" → ");
    const notes = [event.reason, target].filter(Boolean).join(" · ");
    return tableRow([
      timestamp(event.timestamp), event.route_id || event.domain, event.action, event.status, notes,
    ]);
  });
  const eventPlaceholder = hasData ? "No recent events."
    : viewState === "loading" ? "Loading activity…" : "Activity is unavailable.";
  byId("activity-results").replaceChildren(...(events.length ? events : [emptyTable(5, eventPlaceholder)]));
  renderRoutes();
}

function showStatus(label, tone, notice = "") {
  const freshness = byId("freshness");
  setText(freshness, label);
  freshness.dataset.tone = tone;
  const message = byId("snapshot-notice");
  message.hidden = !notice;
  setText(message, notice);
}

function showLastUpdate(watcher) {
  const updated = byId("snapshot-updated");
  const latest = watcher?.last_seen;
  const date = fleetDetail && Number.isFinite(latest) && latest > 0
    ? new Date(latest * 1000)
    : fleetDetail ? null : new Date();
  updated.hidden = !date || !Number.isFinite(date.valueOf());
  if (!updated.hidden) {
    updated.dateTime = date.toISOString();
    setText(updated, (fleetDetail ? "Last seen " : "Checked ") + dateFormat.format(date));
  }
}

async function refresh() {
  if (refreshing) return;
  window.clearTimeout(timer);
  refreshing = true;
  refreshButton.setAttribute("aria-disabled", "true");
  let status;
  try {
    const response = await fetch("./api/status", {
      cache: "no-store",
      credentials: "same-origin",
      signal: AbortSignal.timeout(4500),
    });
    status = response.status;
    if (!response.ok) throw new Error("Status endpoint unavailable");
    const next = await response.json();
    if (!next || typeof next !== "object" || !Array.isArray(next.routes)) throw new Error("Invalid snapshot");
    const signature = JSON.stringify(next);
    const needsRender = signature !== previousPayload || viewState !== "current";
    viewState = "current";
    snapshot = next;
    previousPayload = signature;
    if (needsRender) render();
    showLastUpdate(next.watcher);
    if (next.watcher?.has_snapshot === false) {
      showStatus("No snapshot", "warning", "This watcher is registered, but has yet to send a snapshot to the fleet.");
    } else if (next.watcher?.reachable === false) {
      showStatus("Stale snapshot", "warning", "This watcher is currently unreachable. The details below come from its last received snapshot.");
    } else {
      showStatus("Up to date", "good");
    }
  } catch {
    const previousState = viewState;
    const restricted = [401, 403, 404].includes(status) || (fleetDetail && status === 503);
    if (restricted) {
      snapshot = undefined;
      previousPayload = undefined;
      byId("snapshot-updated").hidden = true;
    }
    viewState = "unavailable";
    if (previousState !== viewState || restricted) render();
    if (status === 404 && fleetDetail) {
      showStatus("Watcher unavailable", "error", "This watcher is no longer listed. Return to All watchers to see the current fleet.");
    } else if (status === 401 || status === 403) {
      showStatus("Access denied", "error", "The status endpoint denied access. Reload the page to sign in again.");
    } else if (status === 503 && fleetDetail) {
      showStatus("Fleet unavailable", "warning", "Waiting for an active watcher to serve the fleet dashboard. Refreshes will continue.");
    } else if (snapshot?.watcher?.has_snapshot !== false && snapshot) {
      showStatus("Refresh failed", "warning", "Showing watcher information from the last successful refresh.");
    } else {
      showStatus("Snapshot unavailable", "error", "The watcher snapshot could not be loaded. Refreshes will continue.");
    }
  } finally {
    refreshButton.removeAttribute("aria-disabled");
    refreshing = false;
    timer = window.setTimeout(refresh, 5000);
  }
}

function updateNavigation() {
  const links = [...byId("dashboard-nav").querySelectorAll('a[href^="#"]')];
  const current = links.find((link) => link.hash === window.location.hash) || links[0];
  for (const link of links) {
    if (link === current) link.setAttribute("aria-current", "location");
    else link.removeAttribute("aria-current");
  }
}

byId("route-search").addEventListener("input", renderRoutes);
byId("route-filter").addEventListener("change", renderRoutes);
byId("route-reset").addEventListener("click", () => {
  byId("route-search").value = "";
  byId("route-filter").value = "all";
  renderRoutes();
  byId("route-search").focus();
});
refreshButton.addEventListener("click", refresh);
byId("fleet-return").hidden = !fleetDetail;
if (fleetDetail) byId("watcher-brand").href = "/";
byId("fleet-labels-link").hidden = !fleetDetail;
window.addEventListener("hashchange", updateNavigation);
updateNavigation();
render();
refresh();
