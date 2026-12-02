"use strict";

// Resource names and event fields come from the cloud account and are untrusted:
// everything is rendered with textContent, never innerHTML.
const $ = (id) => document.getElementById(id);

const fromHash = new URLSearchParams(location.hash.slice(1)).get("token");
if (fromHash) {
  sessionStorage.setItem("token", fromHash);
  history.replaceState(null, "", location.pathname);
}
let findings = [];
// Pasting the server's link into an already open tab only changes the fragment.
addEventListener("hashchange", () => location.reload());

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { Authorization: `Bearer ${sessionStorage.getItem("token") || ""}` },
  });
  if (response.status === 401) {
    throw new Error("Not authorised. Open the dashboard link printed by the server.");
  }
  if (!response.ok) throw new Error(`Request failed (${response.status})`);
  return response.json();
}

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

const badge = (severity) => el("span", severity, `badge ${severity.toLowerCase()}`);

function row(cells) {
  const tr = el("tr");
  for (const cell of cells) {
    const td = el("td");
    td.append(cell instanceof Node ? cell : String(cell));
    tr.append(td);
  }
  return tr;
}

function fill(id, items, render, emptyText, columns) {
  const nodes = items.map(render);
  if (!nodes.length) {
    const empty = el(columns ? "td" : "li", emptyText, "empty");
    if (columns) {
      empty.colSpan = columns;
      const tr = el("tr");
      tr.append(empty);
      nodes.push(tr);
    } else {
      nodes.push(empty);
    }
  }
  $(id).replaceChildren(...nodes);
}

function renderSummary({ account_id, generated_at, summary, drift }) {
  const changes = drift.first_scan
    ? "first scan"
    : `${drift.new.length} new, ${drift.resolved.length} resolved since last scan`;
  $("meta").textContent = `Account ${account_id} · scanned ${generated_at} · ${changes}`;
  const stats = [
    ["Posture score", `${summary.posture_score}/100`],
    ["Attack paths", summary.attack_paths],
    ["Critical findings", summary.severity.CRITICAL],
    ["All findings", summary.findings],
    ["Alerts", summary.alerts],
    ["Coverage gaps", summary.coverage_gaps],
  ];
  $("stats").replaceChildren(...stats.map(([label, value]) => {
    const card = el("div", undefined, "card");
    card.append(el("strong", String(value)), el("span", label));
    return card;
  }));
}

function renderPath(path) {
  const item = el("li");
  const chain = el("div", undefined, "chain");
  chain.append(el("span", path.steps[0].from, "node"));
  for (const step of path.steps) {
    chain.append(el("span", `→ ${step.detail} →`, "edge"), el("span", step.to, "node"));
  }
  item.append(badge(path.severity), chain);
  return item;
}

function renderFix(plan) {
  const item = el("li");
  const details = el("details");
  const broken = plan.paths_broken ? ` — breaks ${plan.paths_broken} path(s)` : "";
  details.append(
    el("summary", `${plan.summary} on ${plan.resource}${broken}`),
    el("pre", plan.commands.join("\n")),
  );
  item.append(details);
  return item;
}

function renderFindings() {
  const wanted = $("filter").value;
  fill("findings", findings.filter((f) => !wanted || f.severity === wanted),
    (f) => row([f.score, badge(f.severity), f.resource_name, f.title, f.controls.join(", ")]),
    "No findings at this severity.", 5);
}

async function load() {
  $("error").hidden = true;
  try {
    const [summary, paths, fixes, alerts, all] = await Promise.all(
      ["summary", "paths", "remediations", "alerts", "findings"].map((n) => api(`/api/${n}`)));
    findings = all;
    renderSummary(summary);
    fill("paths", paths, renderPath, "No attack paths found.");
    fill("fixes", fixes.slice(0, 8), renderFix, "Nothing to fix.");
    fill("alerts", alerts, (a) => row([
      badge(a.severity), a.time,
      a.on_attack_path ? `${a.title} (actor is on an attack path)` : a.title,
      a.actor.split(/[:/]/).pop(), a.technique,
    ]), "No alerts.", 5);
    renderFindings();
  } catch (error) {
    $("error").textContent = error.message;
    $("error").hidden = false;
    $("meta").textContent = "";
  }
}

$("filter").addEventListener("change", renderFindings);
$("rescan").addEventListener("click", async () => {
  $("rescan").disabled = true;
  try {
    await api("/api/rescan", { method: "POST" });
    await load();
  } catch (error) {
    $("error").textContent = error.message;
    $("error").hidden = false;
  } finally {
    $("rescan").disabled = false;
  }
});
load();
