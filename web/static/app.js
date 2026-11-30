const keyInput = document.querySelector("#api-key");
keyInput.value = sessionStorage.getItem("torlook-key") || "";

document.querySelector("#key-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  sessionStorage.setItem("torlook-key", keyInput.value.trim());
  loadActive();
});

document.querySelectorAll("[data-tab]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("[data-tab]").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll("[data-panel]").forEach((panel) => {
      panel.hidden = panel.dataset.panel !== btn.dataset.tab;
    });
    loadActive();
  });
});

document.querySelector("#search-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  loadSearch();
});

document.querySelector("#load-debug").addEventListener("click", loadDebug);
document.querySelectorAll("[data-signal]").forEach((btn) => {
  btn.addEventListener("click", () => sendSignal(btn.dataset.signal));
});
document.querySelector("#close-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  closeCircuit();
});
document.querySelector("#events-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  loadEvents();
});

function apiKey() {
  return sessionStorage.getItem("torlook-key") || "";
}

async function api(path, opts) {
  const headers = Object.assign({}, opts && opts.headers);
  if (apiKey()) headers["X-API-Key"] = apiKey();
  const res = await fetch(path, Object.assign({}, opts, { headers: headers }));
  const body = await res.json().catch(() => ({}));
  if (!res.ok || body.success === false) {
    throw new Error(body.error || ("HTTP " + res.status));
  }
  return body;
}

function clear(node) {
  node.replaceChildren();
}

function el(tag, value, className) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.textContent = value == null ? "" : String(value);
  return node;
}

function showError(node, err) {
  clear(node);
  node.appendChild(el("p", err.message || String(err), "error"));
}

function addTable(node, headers, rows) {
  const table = document.createElement("table");
  const head = document.createElement("tr");
  headers.forEach((name) => head.appendChild(el("th", name)));
  const thead = document.createElement("thead");
  thead.appendChild(head);
  table.appendChild(thead);
  const body = document.createElement("tbody");
  rows.forEach((row) => {
    const tr = document.createElement("tr");
    row.forEach((cell) => tr.appendChild(el("td", cell)));
    body.appendChild(tr);
  });
  table.appendChild(body);
  node.appendChild(table);
}

function activeTab() {
  const btn = document.querySelector("[data-tab].active");
  return btn ? btn.dataset.tab : "findings";
}

function loadActive() {
  loadHealth();
  const tab = activeTab();
  if (tab === "findings") loadFindings();
  if (tab === "circuits") loadCircuits();
  if (tab === "streams") loadStreams();
  if (tab === "guards") loadGuards();
  if (tab === "debug") loadDebug();
}

async function loadHealth() {
  const dot = document.querySelector("#tor-dot");
  const label = document.querySelector("#tor-label");
  try {
    const res = await fetch("/health");
    const data = await res.json();
    if (data.tor_connected) {
      dot.dataset.state = "up";
      label.textContent = data.version || "connected";
    } else {
      dot.dataset.state = "down";
      label.textContent = "control port down";
    }
  } catch (err) {
    dot.dataset.state = "down";
    label.textContent = "health check failed";
  }
}

async function loadFindings() {
  const node = document.querySelector("#findings");
  const meta = document.querySelector("#summary");
  try {
    const data = await api("/api/v1/findings");
    meta.textContent = [
      "level " + data.level,
      "score " + data.score,
      "circuits " + data.circuits,
      "streams " + data.streams,
      "guards " + data.guards,
      "bootstrap " + data.bootstrap
    ].join("  ");
    clear(node);
    const findings = data.findings || [];
    if (findings.length === 0) {
      node.appendChild(el("p", "no findings"));
      return;
    }
    findings.forEach((finding) => {
      const article = document.createElement("article");
      article.className = "finding " + (finding.severity || "info");
      const head = document.createElement("header");
      head.appendChild(el("span", finding.severity));
      head.appendChild(el("span", finding.id));
      head.appendChild(el("span", finding.subject));
      article.appendChild(head);
      article.appendChild(el("p", finding.detail));
      node.appendChild(article);
    });
  } catch (err) {
    meta.textContent = "";
    showError(node, err);
  }
}

async function loadCircuits() {
  const node = document.querySelector("#circuits");
  try {
    const data = await api("/api/v1/circuits");
    clear(node);
    const circuits = data.circuits || [];
    if (circuits.length === 0) {
      node.appendChild(el("p", "no circuits"));
      return;
    }
    addTable(node, ["id", "status", "purpose", "hops", "notes"], circuits.map((c) => [
      c.id,
      c.status,
      c.purpose || "",
      (c.hops || []).map((h) => h.nickname || h.fingerprint).join(", "),
      (c.notes || []).join(" ")
    ]));
  } catch (err) {
    showError(node, err);
  }
}

async function loadStreams() {
  const node = document.querySelector("#streams");
  try {
    const data = await api("/api/v1/streams");
    clear(node);
    const streams = data.streams || [];
    if (streams.length === 0) {
      node.appendChild(el("p", "no streams"));
      return;
    }
    addTable(node, ["id", "status", "circuit", "target", "purpose", "notes"], streams.map((s) => [
      s.id,
      s.status,
      s.circuit_id || "",
      [s.target, s.target_port].filter(Boolean).join(":"),
      s.purpose || "",
      (s.notes || []).join(" ")
    ]));
  } catch (err) {
    showError(node, err);
  }
}

async function loadGuards() {
  const node = document.querySelector("#guards");
  try {
    const data = await api("/api/v1/guards");
    clear(node);
    const guards = data.guards || [];
    if (guards.length === 0) {
      node.appendChild(el("p", "no guards"));
      return;
    }
    addTable(node, ["nickname", "fingerprint", "consensus", "flags", "status"], guards.map((g) => [
      g.nickname || "",
      g.fingerprint || "",
      g.consensus || "",
      (g.flags || []).join(" "),
      (g.status || []).join(" ")
    ]));
  } catch (err) {
    showError(node, err);
  }
}

async function loadSearch() {
  const node = document.querySelector("#search-result");
  const q = document.querySelector("#query").value.trim();
  try {
    const data = await api("/api/v1/search?q=" + encodeURIComponent(q));
    clear(node);
    addTable(node, ["field", "value"], [
      ["nickname", data.nickname],
      ["fingerprint", data.fingerprint],
      ["address", (data.address || "") + ":" + data.orport],
      ["flags", (data.flags || []).join(" ")],
      ["published", data.published || ""],
      ["bandwidth", data.bandwidth || ""]
    ]);
    if (data.raw) node.appendChild(el("pre", data.raw));
  } catch (err) {
    showError(node, err);
  }
}

async function loadDebug() {
  const node = document.querySelector("#debug");
  clear(node);
  await Promise.all([
    section(node, "Bootstrap", "/api/v1/bootstrap", (data) => data.progress + " " + (data.tag || "") + " " + (data.summary || "")),
    section(node, "Listeners", "/api/v1/listeners", (data) => formatListeners(data.listeners)),
    section(node, "Traffic", "/api/v1/traffic", (data) => "read " + data.read + " written " + data.written + " uptime " + data.uptime + " dormant " + data.dormant),
    section(node, "OR connections", "/api/v1/orconns", (data) => formatOR(data.orconns)),
    section(node, "Config", "/api/v1/config", (data) => formatConfig(data.values))
  ]);
}

async function section(node, title, path, format) {
  const block = document.createElement("section");
  block.appendChild(el("h2", title));
  const body = document.createElement("div");
  block.appendChild(body);
  node.appendChild(block);
  try {
    const data = await api(path);
    body.appendChild(el("pre", format(data)));
  } catch (err) {
    body.appendChild(el("p", err.message || String(err), "error"));
  }
}

function formatListeners(groups) {
  if (!groups) return "no listeners";
  const lines = [];
  Object.keys(groups).forEach((name) => {
    lines.push(name + " " + (groups[name] || []).join(" "));
  });
  return lines.join("\n") || "no listeners";
}

function formatOR(conns) {
  if (!conns || conns.length === 0) return "no or connections";
  return conns.map((c) => [c.id, c.target, c.status].filter(Boolean).join(" ")).join("\n");
}

function formatConfig(values) {
  if (!values) return "";
  return Object.keys(values).map((key) => key + "=" + values[key]).join("\n");
}

async function loadEvents() {
  const node = document.querySelector("#debug");
  const seconds = document.querySelector("#event-seconds").value || "5";
  const types = document.querySelector("#event-types").value || "NOTICE,WARN,ERR";
  const block = document.createElement("section");
  block.appendChild(el("h2", "Events"));
  const body = document.createElement("div");
  block.appendChild(body);
  node.prepend(block);
  body.appendChild(el("p", "reading events"));
  try {
    const data = await api("/api/v1/events?seconds=" + encodeURIComponent(seconds) + "&types=" + encodeURIComponent(types));
    clear(body);
    body.appendChild(el("pre", (data.lines || []).join("\n") || "no events"));
  } catch (err) {
    clear(body);
    body.appendChild(el("p", err.message || String(err), "error"));
  }
}

async function sendSignal(name) {
  const node = document.querySelector("#debug");
  try {
    const data = await api("/api/v1/signal", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: name })
    });
    const p = el("p", "signal " + data.signal);
    node.prepend(p);
  } catch (err) {
    const p = el("p", err.message || String(err), "error");
    node.prepend(p);
  }
}

async function closeCircuit() {
  const id = document.querySelector("#circuit-id").value.trim();
  const node = document.querySelector("#debug");
  try {
    await api("/api/v1/circuits/" + encodeURIComponent(id) + "/close", { method: "POST" });
    node.prepend(el("p", "closed " + id));
  } catch (err) {
    node.prepend(el("p", err.message || String(err), "error"));
  }
}

loadHealth();
loadFindings();
