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
    const summary = [
      "level " + data.level,
      "score " + data.score,
      "circuits " + data.circuits,
      "streams " + data.streams,
      "guards " + data.guards,
      "bootstrap " + data.bootstrap
    ];
    if (data.version_status) summary.push("version " + data.version_status);
    if (data.consensus && data.consensus.valid_until) summary.push("consensus " + data.consensus.valid_until);
    meta.textContent = summary.join("  ");
    clear(node);
    const findings = data.findings || [];
    if (findings.length === 0) {
      node.appendChild(el("p", "no findings"));
    } else {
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
    }
    appendProtocol(node, data);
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
    addTable(node, ["id", "status", "purpose", "reason", "conflux", "exit", "hops", "notes"], circuits.map((c) => [
      c.id,
      c.status,
      c.purpose || "",
      c.reason || "",
      c.conflux_id || "",
      [c.exit_nickname, c.exit_consensus].filter(Boolean).join(" "),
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
    addTable(node, ["id", "status", "circuit", "target", "purpose", "reason", "isolation", "notes"], streams.map((s) => [
      s.id,
      s.status,
      s.circuit_id || "",
      [s.target, s.target_port].filter(Boolean).join(":"),
      s.purpose || "",
      s.reason || "",
      isolation(s),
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
    section(node, "Status", "/api/v1/status", (data) => "version " + (data.version || "") + " auth " + (data.auth || "") + " control_rtt_ms " + data.control_rtt_ms),
    section(node, "Capabilities", "/api/v1/capabilities", formatCapabilities),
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

function formatCapabilities(data) {
  return ["info", "events", "config"].map((name) => {
    const lines = data[name] || [];
    return name + "\n" + (lines.join("\n") || "(none)");
  }).join("\n\n");
}

function isolation(stream) {
  const parts = [];
  if (stream.iso_fields) parts.push(stream.iso_fields);
  if (stream.session_group) parts.push("session " + stream.session_group);
  if (stream.nym_epoch) parts.push("epoch " + stream.nym_epoch);
  if (stream.client_protocol) parts.push(stream.client_protocol);
  if (stream.socks_user) parts.push("socks-user");
  return parts.join(" ");
}

function mixLine(mix) {
  return "user " + mix.user + " dns " + mix.dns + " directory " + mix.directory +
    " onion_client " + mix.onion_client + " onion_service " + mix.onion_service + " other " + mix.other;
}

function appendProtocol(node, data) {
  const lines = [];
  if (data.version_status) lines.push("version " + data.version_status);
  if (data.network_liveness) lines.push("liveness " + data.network_liveness);
  if (data.bootstrap_tag) lines.push("tag " + data.bootstrap_tag);
  if (data.consensus) {
    const consensus = data.consensus;
    lines.push("valid-after " + (consensus.valid_after || "") + "  fresh-until " + (consensus.fresh_until || "") + "  valid-until " + (consensus.valid_until || ""));
  }
  if (data.circuit_mix) lines.push("circuits " + mixLine(data.circuit_mix));
  if (data.stream_mix) lines.push("streams " + mixLine(data.stream_mix));
  if (lines.length) node.appendChild(el("pre", lines.join("\n")));
  const reasons = data.reasons || [];
  if (reasons.length) {
    node.appendChild(el("h2", "Reasons"));
    addTable(node, ["kind", "purpose", "reason", "remote", "count"], reasons.map((row) => [
      row.kind || "", row.purpose || "", row.reason || "", row.remote_reason || "", String(row.count)
    ]));
  }
  const exits = data.exits || [];
  if (exits.length) {
    node.appendChild(el("h2", "Exits"));
    addTable(node, ["nickname", "fingerprint", "consensus", "circuits", "age"], exits.map((row) => [
      row.nickname || "", row.fingerprint || "", row.consensus || "", String(row.circuits),
      row.age_seconds == null ? "" : String(row.age_seconds)
    ]));
  }
  const sets = data.conflux || [];
  if (sets.length) {
    node.appendChild(el("h2", "Conflux"));
    addTable(node, ["id", "circuits"], sets.map((set) => [set.id || "", (set.circuits || []).join(" ")]));
  }
  if (data.services) {
    const services = data.services;
    node.appendChild(el("h2", "Services"));
    node.appendChild(el("pre", [
      "use_bridges " + services.use_bridges,
      "bridges " + services.bridges,
      "transports " + services.transports,
      "bridge_digests " + services.bridge_digests,
      "or_connected " + services.or_connected,
      "or_other " + services.or_other,
      "hidden_service_dirs " + services.hidden_service_dirs,
      "onion_current " + ((services.onion_current || []).join(" ") || "0"),
      "onion_detached " + ((services.onion_detached || []).join(" ") || "0")
    ].join("\n")));
  }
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
    const records = data.records || [];
    if (records.length) {
      body.appendChild(el("pre", records.map((record) => (record.type || "") + " " + (record.raw || "")).join("\n")));
    } else {
      body.appendChild(el("pre", (data.lines || []).join("\n") || "no events"));
    }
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
