const API_BASE_URL = "http://localhost:4010";
const sessionKey = "signal-ledger.session";
const byId = id => document.getElementById(id);
const states = ["up", "down", "pending"];
let session = null;
let registering = false;
let endpoints = null;
let selected = null;
let editing = null;

// Each control owns its request. Replacing the selection or ending the session
// cancels the old operation before it can paint data into the new view.
const pending = new Map();

function stop(key) {
  pending.get(key)?.abort();
  pending.delete(key);
}

function message(id, text = "", tone = "") {
  const box = byId(id);
  box.textContent = text;
  box.className = tone;
}

function el(tag, text, className = "") {
  const node = document.createElement(tag);
  node.textContent = text;
  node.className = className;
  return node;
}

async function request(path, method, body, signal) {
  const protectedRoute = path !== "/users" && path !== "/login";
  const headers = {};
  if (protectedRoute) headers.Authorization = "Bearer " + session.token;
  if (body) headers["Content-Type"] = "application/json";
  let response;
  try {
    response = await fetch(API_BASE_URL.replace(/\/+$/, "") + path, {
      method, headers, body: JSON.stringify(body), signal, cache: "no-store"
    });
  } catch {
    throw new Error("Could not reach the monitoring API. Check that the server is running.");
  }
  signal.throwIfAborted();
  if (response.status === 401 && protectedRoute) {
    logout("Your session is no longer valid. Please sign in again.");
    throw new Error("Session ended.");
  }
  let data;
  try {
    data = await response.json();
  } catch {
    if (response.ok) throw new Error("The API returned unreadable JSON. Please retry.");
  }
  if (!response.ok) {
    const errorBody = hasFieldCount(data, 2) &&
      typeof data.code === "string" && typeof data.message === "string" ? data : null;
    const errors = {
      400: "The API rejected the request. Check the submitted values.",
      401: "Invalid username or password.",
      404: "Endpoint could not be found. Refresh the register.",
      415: "The API did not accept the request format.",
      500: "The monitoring API encountered a server error. Please retry."
    };
    if (response.status === 409 && path === "/users") throw new Error("This username is already registered.");
    if (response.status === 409 && data?.code === "url_limit_reached") throw new Error("You have reached the limit of 20 registered URLs.");
    throw new Error(errors[response.status] || errorBody?.message || "API request failed (HTTP " + response.status + ").");
  }
  return data;
}

async function run(key, button, output, loading, work) {
  if (pending.has(key)) return;
  const controller = new AbortController();
  pending.set(key, controller);
  button.disabled = true;
  message(output, loading);
  try {
    await work(controller.signal);
  } catch (error) {
    if (!controller.signal.aborted) message(output, error.message, "error");
  } finally {
    if (pending.get(key) === controller) {
      pending.delete(key);
      button.disabled = false;
    }
  }
}

function requireData(condition) {
  if (!condition) throw new Error("The API returned incomplete or unexpected data. Please retry.");
}

function hasFieldCount(data, count) {
  return data !== null && typeof data === "object" && !Array.isArray(data) && Object.keys(data).length === count;
}

function integerBetween(value, min, max = Number.MAX_SAFE_INTEGER) {
  return Number.isSafeInteger(value) && value >= min && value <= max;
}

function validWebsiteUrl(url) {
  // The browser's URL parser accepts characters and percent escapes that a URI cannot contain.
  if (typeof url !== "string" || url.length > 2048 ||
      /[^A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]/.test(url) ||
      /%(?![\da-f]{2})/i.test(url)) return false;
  const parts = /^https?:\/\/([^/?#]+)([^#]*)(?:#([^#]*))?$/.exec(url);
  if (!parts) return false;
  const [, authority, pathAndQuery, fragment = ""] = parts;
  return /^(?:[^@\[\]]*@)?(?:\[[^\[\]]+\]|[^@:\[\]]+)(?::\d*)?$/.test(authority) &&
    !/[\[\]]/.test(pathAndQuery + fragment) && URL.canParse(url);
}

function validDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(value + "T00:00:00Z");
  return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function validTimestamp(value) {
  return typeof value === "string" && validDate(value.slice(0, 10)) &&
    /^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:(?:[0-5]\d|60)(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/i.test(value);
}

function authMode(register) {
  registering = register;
  const title = register ? "Create account" : "Sign in";
  byId("access-title").textContent = byId("auth-submit").textContent = title;
  byId("access-hint").hidden = !register;
  byId("switch-hint").textContent = register ? "Already registered?" : "New here?";
  byId("switch").textContent = register ? "Sign in" : "Register";
  byId("password").autocomplete = register ? "new-password" : "current-password";
  byId("password").value = "";
  byId("password").setCustomValidity("");
  message("auth-msg");
}

byId("switch").onclick = () => {
  authMode(!registering);
  byId("username").focus();
};
byId("password").oninput = () => byId("password").setCustomValidity("");
byId("auth").onsubmit = event => {
  event.preventDefault();
  const username = byId("username").value;
  const password = byId("password").value;
  // JSON Schema counts Unicode characters, including those outside the BMP.
  if ([...password].length < 8 || [...password].length > 64) {
    byId("password").setCustomValidity("Use 8–64 characters.");
    byId("password").reportValidity();
    return;
  }
  byId("switch").disabled = true;
  run("auth", byId("auth-submit"), "auth-msg", registering ? "Registering…" : "Signing in…", async signal => {
    const data = await request(registering ? "/users" : "/login", "POST", {username, password}, signal);
    signal.throwIfAborted();
    if (registering) {
      requireData(hasFieldCount(data, 2) && integerBetween(data.id, 1) &&
        typeof data.username === "string" && /^[a-zA-Z0-9_]{3,32}$/.test(data.username));
      authMode(false);
      byId("username").value = data.username;
      message("auth-msg", "Registered " + data.username + " (HTTP 201). Sign in to continue.", "success");
      byId("password").focus();
    } else {
      requireData(hasFieldCount(data, 3) && typeof data.access_token === "string" &&
        data.access_token.trim() && data.token_type === "Bearer" && integerBetween(data.expires_in, 1));
      session = {username, token: data.access_token};
      sessionStorage.setItem(sessionKey, JSON.stringify(session));
      byId("auth").reset();
      dashboard();
    }
  }).finally(() => { byId("switch").disabled = false; });
};

function dashboard() {
  byId("access").hidden = true;
  byId("dashboard").hidden = byId("account").hidden = false;
  byId("who").textContent = session.username;
  byId("day").value = new Date().toISOString().slice(0, 10);
  renderRegister();
  loadUrls();
}

function logout(reason = "") {
  for (const key of pending.keys()) stop(key);
  sessionStorage.removeItem(sessionKey);
  session = endpoints = selected = editing = null;
  byId("account").hidden = byId("dashboard").hidden = byId("receipt").hidden = true;
  byId("access").hidden = false;
  byId("auth").reset();
  byId("editor").reset();
  byId("editor").hidden = true;
  for (const id of ["receipt", "records", "who", "summary", "count", "table-count", "edit-msg", "list-msg"]) byId(id).replaceChildren();
  resetDetails();
  for (const id of ["fields", "refresh", "auth-submit", "switch"]) byId(id).disabled = false;
  authMode(false);
  message("auth-msg", reason, reason ? "error" : "");
  byId("username").focus();
}
byId("logout").onclick = () => logout();

function timestamp(value) {
  if (value === null) return "Not checked yet";
  const time = typeof value === "string" ? Date.parse(value) : NaN;
  if (!Number.isFinite(time)) return validTimestamp(value) ? value : "Time unavailable";
  return new Date(time).toISOString().slice(0, 19).replace("T", " ") + " UTC";
}

function validEndpoint(row) {
  return hasFieldCount(row, 9) && integerBetween(row.id, 1) && validWebsiteUrl(row.url) &&
    integerBetween(row.interval_seconds, 30, 300) && integerBetween(row.failure_threshold, 0, 100) &&
    states.includes(row.status) && integerBetween(row.consecutive_failures, 0) &&
    (row.last_checked_at === null || validTimestamp(row.last_checked_at)) &&
    (row.last_status_code === null || integerBetween(row.last_status_code, 100, 599)) &&
    validTimestamp(row.created_at);
}

function tag(status, suffix = "") {
  const name = states.includes(status) ? status : "unknown";
  return el("span", name[0].toUpperCase() + name.slice(1) + suffix, "tag " + name);
}

const headers = Array.from(document.querySelectorAll("th"), cell => cell.textContent);
function hostname(url) {
  return URL.canParse(url) ? new URL(url).hostname || url : url;
}

function values(row) {
  const address = el("div", "", "address");
  address.append(el("strong", hostname(row.url)), el("code", row.url));

  const checked = el("time", timestamp(row.last_checked_at), "checked");
  if (typeof row.last_checked_at === "string" && Number.isFinite(Date.parse(row.last_checked_at))) {
    const date = new Date(row.last_checked_at);
    checked.dateTime = date.toISOString();
    checked.replaceChildren(date.toISOString().slice(11, 19), el("small", date.toLocaleDateString("en-GB", {
      day: "2-digit", month: "short", year: "numeric", timeZone: "UTC"
    })));
  }

  return [address, tag(row.status), row.last_status_code || "—", row.interval_seconds + " s",
    row.consecutive_failures + " / " + row.failure_threshold, checked];
}

function renderRegister() {
  byId("records").replaceChildren();
  byId("summary").replaceChildren();
  for (const state of states) {
    const count = endpoints?.filter(row => row.status === state).length ?? "—";
    byId("summary").append(tag(state, " " + count));
  }
  byId("table-count").textContent = endpoints ? "(" + endpoints.length + ")" : "";
  byId("count").textContent = endpoints ? endpoints.length + " of 20 addresses" : "Count unavailable";
  byId("add").disabled = (endpoints?.length ?? 0) >= 20;
  for (const row of endpoints ?? []) {
    const tr = byId("records").insertRow();
    tr.classList.toggle("selected", row.id === selected?.id);
    const view = el("button", "View");
    view.setAttribute("aria-label", "View website " + row.id);
    view.setAttribute("aria-pressed", String(selected?.id === row.id));
    view.onclick = () => {
      inspect(row);
      byId("inspect-title").focus();
    };
    [...values(row), view].forEach((value, i) => {
      const cell = tr.insertCell();
      cell.dataset.label = headers[i];
      cell.append(value instanceof Node ? value : String(value));
    });
  }
}

function loadUrls() {
  return run("list", byId("refresh"), "list-msg", "Loading endpoints…", async signal => {
    const data = await request("/urls", "GET", undefined, signal);
    signal.throwIfAborted();
    requireData(Array.isArray(data) && data.every(validEndpoint));
    endpoints = data;
    const retained = selected && data.find(row => row.id === selected.id);
    if (retained) inspect(retained);
    else {
      resetDetails();
      renderRegister();
    }
    if (editing && !data.some(row => row.id === editing.id) && !pending.has("edit")) closeEditor();
    message("list-msg", data.length >= 20 ? "Limit of 20 registered URLs reached." : data.length ? "" : "No websites registered yet.", data.length >= 20 ? "warning" : "");
  });
}
byId("refresh").onclick = loadUrls;

function openEditor(row) {
  if (pending.has("edit")) return;
  editing = row;
  byId("editor").hidden = false;
  byId("editor-title").textContent = row ? "Edit settings · #" + row.id : "Add website";
  byId("url").value = row?.url ?? "";
  byId("url").readOnly = !!row;
  byId("interval").value = row?.interval_seconds ?? 30;
  byId("threshold").value = row?.failure_threshold ?? 3;
  byId("url").setCustomValidity("");
  message("edit-msg");
  byId(row ? "interval" : "url").focus();
}
function closeEditor() {
  editing = null;
  byId("editor").hidden = true;
  byId("editor").reset();
}
byId("add").onclick = () => openEditor(null);
byId("cancel").onclick = closeEditor;
byId("inspect-edit").onclick = () => openEditor(selected);
byId("url").oninput = () => byId("url").setCustomValidity("");

function showReceipt(row, updated) {
  const box = byId("receipt");
  box.hidden = false;
  box.replaceChildren(el("h3", updated ? "Settings saved · HTTP 200" : "URL registered · HTTP 201"),
    el("p", "Server response for endpoint #" + row.id));
  const fields = el("dl", "");
  [...values(row), timestamp(row.created_at)].forEach((value, i) => {
    const group = el("div", "");
    const detail = el("dd", "");
    detail.append(value instanceof Node ? value : String(value));
    group.append(el("dt", i === headers.length - 1 ? "Created" : headers[i]), detail);
    fields.append(group);
  });
  box.append(fields, el("p", "Refresh to read the current register. A stateless mock may return the original list."));
}

byId("editor").onsubmit = event => {
  event.preventDefault();
  const url = byId("url").value;
  if (!editing && !validWebsiteUrl(url)) {
    byId("url").setCustomValidity("Enter a complete http:// or https:// URL, up to 2048 characters.");
    byId("url").reportValidity();
    return;
  }
  const body = {};
  if (!editing) body.url = url;
  // Native required/min/max/step validation runs before the submit event.
  const interval = byId("interval").valueAsNumber;
  const threshold = byId("threshold").valueAsNumber;
  if (!integerBetween(interval, 30, 300) || !integerBetween(threshold, 0, 100)) {
    message("edit-msg", "Enter an integer interval of 30–300 and threshold of 0–100.", "error");
    return;
  }
  if (interval !== editing?.interval_seconds) body.interval_seconds = interval;
  if (threshold !== editing?.failure_threshold) body.failure_threshold = threshold;
  if (!Object.keys(body).length) {
    message("edit-msg", "No settings have changed.");
    return;
  }
  const target = editing;
  run("edit", byId("fields"), "edit-msg", "Saving settings…", async signal => {
    const data = await request(target ? "/urls/" + target.id : "/urls", target ? "PATCH" : "POST", body, signal);
    signal.throwIfAborted();
    requireData(validEndpoint(data));
    // A successful write is a receipt. Only GET /urls replaces the register.
    showReceipt(data, !!target);
    closeEditor();
    byId("refresh").focus();
  });
};

function resetDetails() {
  stop("stats");
  stop("alerts");
  selected = null;
  byId("inspect-title").textContent = "Website details";
  byId("subject").replaceChildren();
  byId("details").hidden = byId("inspect-edit").hidden = true;
  byId("pick").hidden = false;
  byId("retry").disabled = byId("load").disabled = false;
  message("stats");
  message("alerts");
}

function inspect(row) {
  resetDetails();
  selected = row;
  byId("details").hidden = byId("inspect-edit").hidden = false;
  byId("pick").hidden = true;
  byId("inspect-title").append(" / ", el("code", "#" + row.id));
  const settings = el("div", "", "settings");
  settings.append(tag(row.status), el("span", "Interval: " + row.interval_seconds + " s"),
    el("span", "Failure threshold: " + row.failure_threshold));
  byId("subject").append(el("h2", hostname(row.url)), el("code", row.url), settings);
  renderRegister();
  loadAlerts();
  if (byId("day").value) loadStats();
}

function loadAlerts() {
  const id = selected.id;
  run("alerts", byId("retry"), "alerts", "Loading alerts…", async signal => {
    const data = await request("/urls/" + id + "/alerts", "GET", undefined, signal);
    signal.throwIfAborted();
    requireData(Array.isArray(data) && data.every(alert => hasFieldCount(alert, 5) &&
      integerBetween(alert.id, 1) && alert.url_id === id &&
      integerBetween(alert.failure_count, 1) && integerBetween(alert.failure_threshold, 0, 100) &&
      validTimestamp(alert.created_at)));
    message("alerts", data.length ? "" : "No alerts recorded for this endpoint.");
    for (const alert of data) {
      const entry = el("article", "", "entry");
      entry.append(el("time", timestamp(alert.created_at)), el("strong", "Failure threshold exceeded"),
        el("p", "Recorded failures: " + alert.failure_count + " · Threshold at the time: " + alert.failure_threshold));
      byId("alerts").append(entry);
    }
  });
}
byId("retry").onclick = loadAlerts;

function loadStats() {
  const day = byId("day").value;
  const id = selected.id;
  if (!validDate(day)) {
    message("stats", "Choose a UTC date in YYYY-MM-DD format.", "error");
    return;
  }
  run("stats", byId("load"), "stats", "Loading report…", async signal => {
    const data = await request("/urls/" + id + "/statistics?date=" + day, "GET", undefined, signal);
    signal.throwIfAborted();
    requireData(hasFieldCount(data, 5) && data.url_id === id && validDate(data.date) &&
      [data.total_checks, data.successful_checks, data.failed_checks].every(n => integerBetween(n, 0)) &&
      data.total_checks === data.successful_checks + data.failed_checks);
    message("stats");
    const box = byId("stats");
    box.append(el("p", "Report · " + data.date + " UTC", "secondary"));
    if (data.date !== day) box.append(el("p", "The API returned a different day than requested."));
    const metrics = el("dl", "", "metrics");
    for (const [label, count] of [["Total checks", data.total_checks], ["Successful", data.successful_checks], ["Failed", data.failed_checks]]) {
      const metric = el("div", "");
      metric.append(el("dt", label), el("dd", count, label.toLowerCase()));
      metrics.append(metric);
    }
    box.append(metrics);
    const bar = el("div", "", "bar");
    bar.setAttribute("aria-hidden", "true");
    // Flex weights use raw counts. Zero counts leave the neutral track visible.
    for (const [count, color] of [[data.successful_checks, "good"], [data.failed_checks, "bad"]]) {
      const segment = el("span", "", color);
      segment.style.flexGrow = count;
      bar.append(segment);
    }
    box.append(bar);
    if (data.total_checks) {
      const percent = new Intl.NumberFormat("en", {style: "percent", maximumFractionDigits: 1});
      const legend = el("p", "", "percentages");
      legend.append(el("span", percent.format(data.successful_checks / data.total_checks) + " successful"),
        el("span", percent.format(data.failed_checks / data.total_checks) + " failed"));
      box.append(legend);
    } else {
      box.append(el("p", "No checks recorded for this date."));
    }
  });
}
byId("day").oninput = () => {
  stop("stats");
  byId("load").disabled = false;
  message("stats", "Load statistics for the selected UTC date.");
};
byId("day-form").onsubmit = event => { event.preventDefault(); loadStats(); };

try {
  const saved = JSON.parse(sessionStorage.getItem(sessionKey));
  if (typeof saved?.token === "string" && saved.token.trim() && typeof saved.username === "string") session = saved;
} catch {
  sessionStorage.removeItem(sessionKey);
}
if (session) dashboard();
