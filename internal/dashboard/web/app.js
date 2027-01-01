"use strict";
const $ = (id) => document.getElementById(id);
const paths = {
  inbox: "M2 13l4-9h12l4 9v7H2Z M2 13h6l2 3h4l2-3h6",
  case: "M3 7H21V21H3Z M8 7V3h8v4 M3 13h18m-9-2v4",
  alert: "M8 2h8l6 6v8l-6 6H8l-6-6V8Z M12 7v6m0 4h.01",
  down: "m6 9 6 6 6-6",
  chat: "M3 4h18v13H9l-6 4Z M8 9h8m-8 4h5",
  shield: "M12 2 3 6v6q0 6 9 10 9-4 9-10V6Z M8 12l3 3 5-6",
  folder: "M3 6Q3 4 5 4h5l2 3h8q1 0 1 2v10H3Z M8 13h8m-8 3h5",
  terminal: "M3 4h18v16H3Z M7 9l3 3-3 3m6 0h4",
  chart: "M3 3v18h18M7 16v-4m5 4V6m5 10V9",
  search: "M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0Zm-2 6 6 6",
  filter: "M3 5h18l-7 8v6l-4 2v-8Z",
  help: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM9 9a3 3 0 1 1 5 2l-2 2v1m0 3h.01",
  right: "m9 6 6 6-6 6",
  left: "m15 6-6 6 6 6",
  close: "M6 6l12 12M6 18 18 6",
  refresh:
    "M20 4v6h-6M4 20v-6h6M4 9a8.5 8.5 0 0 1 16 1M4 14a8.5 8.5 0 0 0 16 1",
  download: "M12 3v12m-5-5 5 5 5-5M3 16v4h18v-4",
  layers: "M2 7l10-5 10 5-10 5ZM2 12l10 5 10-5M2 17l10 5 10-5",
  clock: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM12 6v6l4 2",
  flag: "M5 22V3q4-2 8 0t7 0v10q-3 2-7 0t-8 0",
  check: "M4 12l5 5L20 6",
  globe:
    "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM2 12h20M12 2q-9 10 0 20 9-10 0-20",
  pulse: "M2 12h5l3-9 4 18 3-9h5",
};
function icon(k) {
  return `<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[k]}"/></svg>`;
}
document
  .querySelectorAll("[data-icon]")
  .forEach((el) => (el.innerHTML = icon(el.dataset.icon)));
const escapeMap = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => escapeMap[c]);
const label = (v) => esc((v || "—").replaceAll("_", " "));
const utc = (t) => new Date(t).toISOString().slice(0, 19).replace("T", " ");
const fmt = (n) => n.toLocaleString("en-US");
const colors = ["var(--series)", "#ffb119", "#5aa5d9", "var(--other)"];
const windows = {
  "1h": 3600000,
  "24h": 86400000,
  "7d": 604800000,
  "All time": 0,
};
const pageSize = 12;
let exact = null,
  indicatorsOff = true,
  matchesOnly = false;
function review(e, serial, full) {
  const selected = events.find((x) => x.id === e.id);
  if (!selected) return;
  const a = selected.incident;
  const history = events.filter((x) => x.incident === a);
  const advice = {
    "Network review":
      "Compare the Suricata signature and traffic direction with the original flow.",
    "Runtime review":
      "Verify the process and parent in Falco against the deployment log.",
    "Malware review":
      "Check the original ClamAV report and confirm quarantine status.",
    "Host review": "Compare the host finding with the maintenance window.",
    "Sign-in review":
      "Confirm the login method and account owner in the SSH journal.",
    "Cross-source review":
      "Compare the SSH journal and CrowdSec timestamps. A shared IP can represent several people.",
    "Source review":
      "Check the CrowdSec decision and verify enforcement separately in the bouncer.",
  };
  $("reviewTitle").textContent =
    a.playbook + " · " + (a.priority ? "Priority" : "Routine");
  const lines = [
    "Alerts: " +
      history.length +
      " · Sources: " +
      new Set(history.map((x) => x.source)).size +
      " · First receipt " +
      utc(history.at(-1).time) +
      " UTC.",
    history.filter((x) => x.status === "pending").length +
      " pending · " +
      history.filter((x) => x.severity === "critical").length +
      " critical · " +
      history.filter((x) => x.ai_decision === "flagged").length +
      " flagged.",
    ...(a.matches
      ? [
          "Source IP matches in the last local sweep: " +
            a.matches +
            ". Confirm the list is current before acting.",
        ]
      : []),
    advice[a.playbook],
  ];
  $("reviewSteps").replaceChildren(
    ...lines.map((line) => {
      const li = document.createElement("li");
      li.textContent = line;
      return li;
    }),
  );
  if (a.suggest != null) {
    const b = document.createElement("button");
    b.className = "link";
    b.textContent =
      "Review priority alert #" + a.suggest + " with full incident";
    b.onclick = () => {
      if (serial === detailRequest) details(history, a.suggest, true);
    };
    if (a.suggest !== e.id || !full) $("reviewSteps").after(b);
  }
}
let events = [],
  visible = [],
  groups = [],
  now = Date.now(),
  page = 0,
  view = "Alerts Explorer",
  tab = "All",
  range = "24h",
  loaded = false,
  loading = false,
  detailRequest = 0;
function buttons(id, options, active) {
  $(id).innerHTML = Object.entries(options)
    .map(
      ([name, k]) =>
        `<button aria-pressed="${active === name}">${k ? icon(k) : ""}${name}</button>`,
    )
    .join("");
}
function chart(title, key, graphic) {
  const totals = new Map();
  for (const e of visible) totals.set(e[key], (totals.get(e[key]) || 0) + 1);
  const top = [...totals].sort((a, b) => b[1] - a[1]).slice(0, 3);
  const remainder = visible.length - top.reduce((n, row) => n + row[1], 0);
  if (remainder) top.push(["Other", remainder]);
  const start =
    now -
    (windows[range] || Math.max(3600000, ...visible.map((e) => now - e.time)));
  const span = now - start;
  const bins = Array.from({ length: 24 }, () => [0, 0, 0, 0]);
  for (const e of visible) {
    const bin = Math.max(
      0,
      Math.min(23, Math.floor((24 * (e.time - start)) / span)),
    );
    const index = top.findIndex(([name]) => name === e[key]);
    bins[bin][index < 0 ? 3 : index]++;
  }
  const sum = (a) => a.reduce((x, y) => x + y, 0);
  const max = Math.max(2, Math.ceil(Math.max(...bins.map(sum)) / 2) * 2);
  const scale = (i) => utc(start + (span * i) / 24);
  const tick = (i) =>
    span > 86400000 ? scale(i).slice(5, 10) : scale(i).slice(11, 16);
  const legend = top
    .map(
      ([name, n], i) =>
        `<button title="${esc(name)}" ${i === 3 ? "disabled" : ""}><b style="background:${colors[i]}"></b><span>${esc(name)}</span>${fmt(n)}<em>${Math.round((n / visible.length) * 100)}%</em></button>`,
    )
    .join("");
  const bars = bins
    .map(
      (values, i) =>
        `<div class="bar" title="${scale(i)} UTC · ${sum(values)} alerts">${values.map((v, j) => (v ? `<div style="height:${(100 * v) / max}%;background:${colors[j]}"></div>` : "")).join("")}</div>`,
    )
    .join("");
  return `<article class="panel"><h3>${icon(graphic)}${title}<small>${fmt(totals.size)} unique</small></h3><div class="plot"><div class="key" data-key="${key}">${legend || "<small>No matching alerts</small>"}</div><div class="bars" role="img" aria-label="${title} volume across 24 time buckets, peak ${Math.max(...bins.map(sum))}"><div class="grid">${[max, max / 2, 0].map((n) => `<div><span>${n}</span></div>`).join("")}</div>${bars}<div class="axis">${[0, 8, 16, 24].map((i) => `<span>${tick(i)}</span>`).join("")}</div></div></div></article>`;
}
const severityRank = ["info", "low", "medium", "high", "critical"];
function severity(v) {
  return `<span class="badge ${severityRank.includes(v) ? v : ""}">${esc(v)}</span>`;
}
const findingNames = new Map([
  ["runtime-alert", "Runtime warning"],
  ["network-alert", "Network signature alert"],
  ["malware-detection", "Malware detected"],
  ["scheduled-tasks", "Scheduled task changed"],
  ["privilege-denied", "Privilege request denied"],
  ["tcp-pressure", "TCP pressure increased"],
  ["ssh-success-after-failures", "SSH success after failures"],
  ["account-files", "Account files changed"],
  ["ssh-config", "SSH configuration changed"],
  ["memory-pressure", "Memory pressure"],
]);
function finding(e) {
  return e.source === "crowdsec" ? e.type : findingNames.get(e.type) || e.type;
}
const sources = {
  "Host findings": "host",
  CrowdSec: "crowdsec",
  "SSH Journal": "journal",
};

function drawOverview() {
  const span =
    windows[range] || Math.max(3600000, ...visible.map((e) => now - e.time));
  const start = now - span;
  const bins = Array.from({ length: 96 }, () => [0, 0, 0]);
  const stats = [
    ["Pending review", "inbox", (e) => e.status === "pending"],
    ["Critical", "alert", (e) => e.severity === "critical"],
    ["High severity", "flag", (e) => e.severity === "high"],
    ["Reviewed", "check", (e) => e.status === "reviewed"],
  ].map(([title, key, test]) => ({
    title,
    key,
    test,
    points: Array(24).fill(0),
  }));
  for (const e of visible) {
    const i = Math.min(
      95,
      Math.max(0, Math.floor(((e.time - start) * 96) / span)),
    );
    bins[i][e.severity === "critical" ? 2 : e.severity === "high" ? 1 : 0]++;
    for (const stat of stats)
      if (stat.test(e)) stat.points[Math.floor(i / 4)]++;
  }
  $("stats").innerHTML = stats
    .map(({ title, key, points }) => {
      const peak = Math.max(...points, 1);
      const line = points
        .map((v, i) => i * 4 + "," + (28 - (v * 25) / peak))
        .join(" ");
      return `<article class="panel stat"><div>${title}${icon(key)}</div><div><strong>${fmt(points.reduce((a, b) => a + b, 0))}</strong><svg aria-hidden="true" width="94" height="32" viewBox="0 0 94 32"><polygon fill="currentColor" opacity=".11" points="0,31 ${line} 92,31"/><polyline points="${line}" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/></svg></div></article>`;
    })
    .join("");
  const totals = bins.map(([a, b, c]) => a + b + c);
  const peak = Math.max(...totals);
  const max = Math.max(3, Math.ceil(peak / 3) * 3);
  const tick = (i) => utc(start + (span * i) / 96);
  const bars = bins
    .map(
      (values, i) =>
        `<div class="bar" title="${tick(i)} UTC · ${totals[i]} alerts · ${values[2]} critical · ${values[1]} high · ${values[0]} other">${values.map((n) => `<div style="height:${(n * 100) / max}%"></div>`).join("")}</div>`,
    )
    .join("");
  const labels = [0, 16, 32, 48, 64, 80, 96]
    .map(
      (i) =>
        `<span>${span > 86400000 ? tick(i).slice(5, 10) : tick(i).slice(11, 16)}</span>`,
    )
    .join("");
  $("volume").innerHTML =
    `<div class="bars" role="img" aria-label="UTC alerts across 96 intervals, peak ${peak}"><div class="grid">${[max, (max * 2) / 3, max / 3, 0].map((n) => `<div><span>${n}</span></div>`).join("")}</div>${bars}<div class="axis">${labels}</div></div>`;
}

function render(resetPage = true) {
  $("sweep").hidden = indicatorsOff && !matchesOnly;
  $("showMatches").hidden = !matchesOnly && !events.some((e) => e.hit);
  $("showMatches").textContent = matchesOnly
    ? "Show all alerts"
    : "Show matches";
  if (resetPage) page = 0;
  document
    .querySelectorAll("[data-page]")
    .forEach((b) => b.setAttribute("aria-pressed", b.dataset.page === view));
  $("title").textContent = $("crumb").textContent =
    view === "Alerts Explorer" ? "Alerts" : view;
  $("pending").textContent = fmt(
    events.filter((e) => e.status === "pending").length,
  );
  $("pending").title = "Pending in the entire loaded snapshot";
  document.title = view + " · ALYA";
  buttons(
    "tabs",
    { All: "layers", Pending: "clock", Flagged: "flag", Reviewed: "check" },
    tab,
  );
  $("ranges").value = range;
  const query = $("search").value.trim().toLowerCase();
  const alertID = /^#\d+$/.test(query) ? query.slice(1) : null;
  const filters = ["severity", "decision", "source"].filter((k) => $(k).value);
  $("nfilters").textContent =
    filters.filter((k) => k !== "source" || !sources[view]).length +
      Number(tab !== "All") +
      Number(matchesOnly) || "";
  visible = events.filter(
    (e) =>
      (!matchesOnly || e.hit) &&
      (!windows[range] || now - e.time <= windows[range]) &&
      (view !== "Investigations" || e.investigation) &&
      (!sources[view] || e.source === sources[view]) &&
      (view !== "Vigil cases" || e.vigil_case) &&
      (tab === "All" ||
        (tab === "Flagged"
          ? e.ai_decision === "flagged"
          : e.status === tab.toLowerCase())) &&
      filters.every(
        (k) => e[k === "decision" ? "ai_decision" : k] === $(k).value,
      ) &&
      (exact
        ? e[exact] === $("search").value
        : alertID !== null
          ? String(e.id) === alertID
          : !query ||
            e.origin.toLowerCase().includes(query) ||
            e.type.toLowerCase().includes(query) ||
            finding(e).toLowerCase().includes(query) ||
            String(e.id) === query),
  );
  $("download").disabled = !visible.length;
  $("count").textContent = fmt(visible.length);
  drawOverview();
  if (!$("charts").hidden) drawBreakdown();
  const mode = $("group").value;
  const map = new Map();
  for (const e of visible) {
    const key =
      mode === "incident" ? e.incident.id : mode === "ip" ? e.origin : e.id;
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(e);
  }
  groups = [...map.values()].map((list) => ({
    list,
    latest: list[0],
    risk: Math.max(...list.map((e) => e.risk_score || 0)),
    severity:
      severityRank[
        Math.max(...list.map((e) => severityRank.indexOf(e.severity)))
      ],
    pending: list.filter((e) => e.status === "pending").length,
    types: new Set(list.map((e) => e.type)).size,
  }));
  const sort = $("sort").value;
  groups.sort(
    (a, b) =>
      (sort === "risk"
        ? b.risk - a.risk
        : sort === "volume"
          ? b.list.length - a.list.length
          : 0) || b.latest.time - a.latest.time,
  );
  $("sourceColumn").textContent =
    view === "Investigations" ? "Assessment" : "Source";
  $("subtitle").textContent =
    view === "Investigations" ? "Assessment history" : "Review queue";
  $("summary").textContent =
    mode === "incident"
      ? fmt(groups.length) + (groups.length === 1 ? " incident" : " incidents")
      : mode === "ip"
        ? fmt(groups.length) + (groups.length === 1 ? " origin" : " origins")
        : "Individual events";
  drawRows();
}
function drawRows() {
  page = Math.max(0, Math.min(page, Math.ceil(groups.length / pageSize) - 1));
  const start = page * pageSize;
  $("rows").innerHTML = groups
    .slice(start, start + pageSize)
    .map((g, i) => {
      const e = g.latest,
        stamp = utc(e.time),
        status = g.pending ? "pending" : e.status;
      const sub =
        view === "Investigations"
          ? label(e.investigation.state)
          : e.source === "journal"
            ? "SSH journal"
            : e.source === "host"
              ? "Local host"
              : "CrowdSec";
      const origin = e.source === "host" ? "Local host" : esc(e.origin);
      const source =
        e.source === "host" && view !== "Investigations"
          ? {
              "runtime-alert": "Falco",
              "network-alert": "Suricata",
              "malware-detection": "ClamAV",
            }[e.type] || "Host checks"
          : sub;
      return `<tr data-index="${start + i}">
<td>${severity(g.severity)}</td>
<td><button class="link" title="${esc(e.type)}"><span class="clip">${esc(finding(e))}</span></button>${g.types > 1 ? `<small>+${g.types - 1} more</small>` : ""}</td>
<td class="origin">${origin}${g.list.some((x) => x.hit) ? "<small>IP list match</small>" : ""}</td><td>${source}</td><td>${fmt(g.list.length)}</td>
<td>${g.risk || "—"}</td><td><span class="state ${status === "pending" || status === "reviewed" ? status : ""}">${esc(status)}</span></td>
<td title="${stamp} UTC">${stamp.slice(11)}${stamp.slice(0, 10) !== utc(now).slice(0, 10) ? `<small>${stamp.slice(0, 10)}</small>` : ""}</td><td>${icon("right")}</td></tr>`;
    })
    .join("");
  $("showing").textContent = groups.length
    ? `${start + 1}–${Math.min(groups.length, start + pageSize)} of ${fmt(groups.length)}`
    : "0 results";
  $("prev").disabled = page === 0;
  $("next").disabled = start + pageSize >= groups.length;
  $("page").textContent = page + 1;
  $("empty").hidden = groups.length > 0;
  $("empty").innerHTML = events.length
    ? '<h2>No matching alerts</h2><p>Try another time window or view all alerts.</p><button id="clear">Show all alerts</button>'
    : loaded
      ? '<h2>Waiting for the first alert</h2><p>Check host monitoring or connect a CrowdSec notification.</p><button id="guide">Open console guide</button>'
      : "<p>No queue snapshot available yet.</p>";
}
function drawer(title) {
  $("drawer").classList.remove("workspace");
  $("drawerTitle").textContent = title;
  if (!$("drawer").open) $("drawer").showModal();
  $("drawer").scrollTop = 0;
}
async function details(list, id, full = false) {
  const serial = ++detailRequest;
  drawer("Alert #" + id);
  $("details").textContent = "Loading evidence…";
  try {
    const response = await fetch("/api/events/" + id);
    if (!response.ok) throw Error();
    const e = await response.json();
    if (serial !== detailRequest) return;
    $("details").innerHTML =
      `${severity(e.severity)} <strong>${esc(e.source === "host" ? "Local host" : e.src_ip)}</strong><h3>${esc(e.type)}</h3>
 <div class="inspectTabs"><button id="evidenceTab" aria-pressed="true">Overview</button><button id="chatTab" aria-pressed="false">Ask Alya</button></div>
 <div id="caseChat" hidden></div><div id="overview">
 <div id="progress"></div>
 <dl><dt>Received</dt><dd>${utc(e.created_at)} UTC</dd><dt>Source</dt><dd>${esc(e.source)}</dd><dt>Risk score</dt><dd>${esc(e.risk_score) || "—"}</dd><dt>Decision</dt><dd>${label(e.ai_decision)}</dd><dt>Review status</dt><dd>${esc(e.status)}</dd></dl>
 <h3 id="reviewTitle"></h3><ol id="reviewSteps"></ol><h3>Source evidence</h3><p class="evidence">${esc(e.payload) || "No message attached."}</p>
 <div id="assessment"></div><div id="vigil" role="status"></div>
 <h3>Timeline · ${list.length} matching</h3><p class="muted">${full ? '<span id="fullIncident">Full incident</span>' : "Current selection"}, newest first · UTC</p><div id="timeline"></div></div>`;
    bindCase(e, serial);
    review(e, serial, full);
    bindVigil(e);
    const timeline = $("timeline");
    let offset = 0;
    function more() {
      const batch = list.slice(offset, offset + 30);
      for (const item of batch) {
        const button = document.createElement("button");
        button.className = "timeline";
        button.setAttribute("aria-pressed", item.id === id);
        button.innerHTML = `<small>${utc(item.time)} · #${item.id} · ${esc(item.source)} · ${esc(item.severity)}${item.hit ? " · IP list match" : ""}</small>${esc(item.type)}`;
        button.onclick = () => details(list, item.id, full);
        timeline.append(button);
      }
      offset += batch.length;
      if (offset < list.length) {
        const b = document.createElement("button");
        b.textContent = "Show older events";
        b.onclick = () => {
          b.remove();
          more();
        };
        timeline.append(b);
      }
    }
    more();
  } catch {
    if (serial === detailRequest)
      $("details").textContent =
        "Unable to load this event. Refresh the console and try again.";
  }
}
function guide() {
  ++detailRequest;
  drawer("Console guide");
  $("details").innerHTML =
    `<h3>Alerts Explorer</h3><p>View up to 5,000 recent queue events. Times are UTC. Search by IP, scenario or #ID. Open Breakdown and select a legend entry to search for its label.</p>
 <h3>Incidents</h3><p>Same source IP or same host rule, joined while the gap between alerts stays within your correlation window. Priority means critical, flagged or matched to a local IP list. The review uses the full snapshot even when filters narrow the table.</p><h3>Grouped rows</h3><p>The scenario and time come from the latest matching event. Severity and risk show the highest values in the group. A group stays pending while any matching alert needs review. Select a row to inspect its timeline. The sidebar count covers every pending event in the loaded snapshot. Cards and volume reflect filtered events by receipt time, before grouping.</p>
 <h3>Investigations</h3><p>The folder view shows saved assessment attempts, including failures. Reports are advisory. Check billed usage with your provider.</p>
 <h3>SSH Journal</h3><p>The status bar counts visible SSH journal entries in the last scan window. The table shows saved findings. If expected logins are missing, check journal access for the service account.</p>
 <h3>Local access</h3><p>Operators can ask the model a question and, when configured, open a restricted Vigil case. Use the CLI to mark an alert reviewed. The table refreshes every 30 seconds when the drawer is closed.</p>`;
}
async function refresh() {
  if (loading) return;
  loading = true;
  $("refresh").disabled = true;
  try {
    const response = await fetch("/api/events");
    if (!response.ok) throw Error();
    const data = await response.json();
    $("version").textContent = data.version;
    const byID = new Map();
    for (const a of data.incidents) for (const id of a.events) byID.set(id, a);
    const sweep = data.indicators;
    const n = Object.keys(sweep.matches || {}).length;
    indicatorsOff = sweep.state === "off";
    $("sweepStatus").textContent = indicatorsOff
      ? "Local IP list is off. Clear the matches filter to view other alerts."
      : sweep.state === "checked"
        ? "Local IP list · Matches: " +
          n +
          " in " +
          fmt(sweep.count) +
          " alerts with a source IP · " +
          utc(sweep.checked) +
          " UTC"
        : sweep.state === "waiting"
          ? "Waiting for first IP list check"
          : "IP list unavailable. Check the file and permissions.";
    events = data.events.map((e) => ({
      ...e,
      incident: byID.get(e.id),
      hit: !!sweep.matches?.[e.id],
      origin: e.source === "host" ? "Host · " + e.type : e.src_ip,
      time: Date.parse(e.created_at),
    }));
    now = Date.parse(data.now);
    loaded = true;
    $("sync").className = "ok";
    $("sync").textContent = "Updated " + utc(now).slice(11) + " UTC";
    $("notice").hidden = data.total <= events.length;
    $("notice").textContent =
      `Showing the latest ${fmt(events.length)} of ${fmt(data.total)} queue events. Filters and charts apply to this snapshot.`;
    render(false);
  } catch {
    $("sync").textContent = loaded
      ? "Offline · showing last snapshot"
      : "Connection failed";
    $("sync").className = "error";
  } finally {
    loading = false;
    $("refresh").disabled = false;
  }
}
$("showMatches").onclick = () => {
  const enable = !matchesOnly;
  navigate("Alerts Explorer");
  range = "All time";
  matchesOnly = enable;
  render();
};
function reset() {
  matchesOnly = false;
  exact = null;
  for (const k of ["search", "decision", "severity", "source"]) $(k).value = "";
  tab = "All";
  $("source").value = sources[view] || "";
}
function navigate(name) {
  view = name;
  reset();
  $("source").disabled = Boolean(sources[view]);

  $("group").value =
    view === "Investigations" || view === "Vigil cases" ? "event" : "incident";
  render();
}
for (const d of [
  "local_review",
  "flagged",
  "below_threshold",
  "cooldown",
  "deferred",
  "disabled",
  "budget_exhausted",
  "would_activate",
])
  $("decision").add(new Option(label(d), d));
document
  .querySelectorAll("[data-page]")
  .forEach((b) => (b.onclick = () => navigate(b.dataset.page)));
$("tabs").onclick = (e) => {
  const b = e.target.closest("button");
  if (b) {
    tab = b.textContent;
    render();
  }
};
$("ranges").onchange = () => {
  range = $("ranges").value;
  render();
};
function drawBreakdown() {
  $("charts").innerHTML =
    chart("Origin", "origin", "globe") + chart("Scenario", "type", "pulse");
}
$("breakdown").onclick = () => {
  if ($("charts").hidden) drawBreakdown();
  $("charts").hidden = !$("charts").hidden;
  $("breakdown").setAttribute("aria-expanded", !$("charts").hidden);
};
$("guideLink").onclick = guide;
$("charts").onclick = (e) => {
  const b = e.target.closest("button");
  if (b && !b.disabled) {
    exact = b.parentElement.dataset.key;
    $("search").value = b.title;
    render();
  }
};
$("filters").onclick = () => {
  $("options").hidden = !$("options").hidden;
  $("filters").setAttribute("aria-expanded", !$("options").hidden);
};
$("reset").onclick = () => {
  reset();
  render();
};
$("search").oninput = () => {
  exact = null;
  render();
};
for (const k of ["severity", "source", "decision", "group", "sort"])
  $(k).onchange = () => render();
$("rows").onclick = (e) => {
  const tr = e.target.closest("tr");
  if (tr) {
    const g = groups[tr.dataset.index];
    details(
      $("group").value === "incident"
        ? g.list
        : visible.filter((item) => item.origin === g.latest.origin),
      g.latest.id,
    );
  }
};
$("prev").onclick = () => {
  page--;
  drawRows();
};
$("next").onclick = () => {
  page++;
  drawRows();
};
$("close").onclick = () => $("drawer").close();
$("drawer").onclick = (e) => {
  if (
    e.target === $("drawer") &&
    e.clientX < $("drawer").getBoundingClientRect().left
  )
    $("drawer").close();
};
$("help").onclick = guide;
$("empty").onclick = (e) => {
  if (e.target.id === "clear") {
    range = "All time";
    navigate("Alerts Explorer");
  }
  if (e.target.id === "guide") guide();
};
$("refresh").onclick = refresh;
$("download").onclick = () => {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(
    new Blob(
      [
        JSON.stringify(
          visible.map(({ incident, ...event }) => ({
            ...event,
            incident_id: incident.id,
          })),
          null,
          2,
        ),
      ],
      { type: "application/json" },
    ),
  );
  a.download = "alya-alerts.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
document.onkeydown = (e) => {
  if (e.key === "/" && !$("drawer").open && e.target !== $("search")) {
    e.preventDefault();
    $("search").focus();
  }
};
render();
refresh();
setInterval(() => {
  if (!document.hidden && !$("drawer").open) refresh();
}, 30000);

const threads = new Map();
let activity;
let activeCase;
const decisions = {
  local_review:
    "Host finding for local review. No automatic model request or IP ban.",
  flagged:
    "Risk reached the flag threshold. Eligible high-risk assessments have no daily cap.",
  below_threshold: "Risk fell below the configured activation threshold.",
  cooldown: "An earlier flag for this IP suppressed a repeat escalation.",
  disabled: "Automated scoring was disabled at arrival.",
  deferred: "Resource mode paused model work when this alert arrived.",
  budget_exhausted: "The shadow budget could not cover this assessment.",
  would_activate:
    "Shadow mode simulated an assessment without calling the provider.",
};

function why(e) {
  const rule =
    decisions[e.ai_decision] ||
    (e.level === 0 ? "Recorded locally by policy." : "No decision recorded.");
  const base = { medium: 40, high: 60, critical: 90 }[e.severity];
  if (!base || !e.risk_score) return rule;
  const signal =
    e.risk_score > base
      ? " A different recent scenario for the same IP raised the score to " +
        e.risk_score +
        "."
      : "";
  return (
    "Base risk " +
    base +
    " for " +
    e.severity +
    " severity." +
    signal +
    " " +
    rule
  );
}
function showProgress(e) {
  const a = e.investigation;
  const reason =
    activity?.eventID === e.id && activity.manual_only
      ? "Manual review only. This scenario is excluded from automatic model requests."
      : why(e);
  const stage =
    activity?.event === e.id
      ? activity.phase
      : a?.state === "complete"
        ? "Assessment saved"
        : a?.state === "failed"
          ? "Assessment failed"
          : a?.state === "reserved"
            ? "Reserved · no result saved"
            : e.ai_decision === "flagged"
              ? "Flagged for review"
              : "Local triage";
  $("progress").innerHTML =
    `<div class="activity"><strong>${esc(stage)}</strong><span>${esc(reason)}</span></div>`;
  $("assessment").innerHTML =
    "<h3>Investigation</h3>" +
    (a
      ? `<p class="muted">${esc(a.state)} · ${fmt(a.reserved_tokens)} tokens reserved · ${utc(a.started)} UTC</p><p class="evidence">${esc(a.report) || "No report available."}</p>`
      : '<p class="muted">No model request recorded for this alert.</p>');
}

const hostThreads = ["Main chat", "Side question"];
function openAssistant(key = hostThreads[0]) {
  const serial = ++detailRequest;
  drawer("Ask Alya");
  $("drawer").classList.add("workspace");
  $("details").innerHTML = `
    <div class="sessions">
      <div class="sessionList" role="group" aria-label="Conversations"></div>
      <div id="caseChat"></div>
    </div>`;
  const list = $("details").querySelector(".sessionList");
  for (const name of hostThreads) {
    const button = document.createElement("button");
    button.textContent = name;
    button.setAttribute("aria-pressed", name === key);
    button.onclick = () => openAssistant(name);
    list.append(button);
  }
  for (const [id, thread] of threads) {
    if (
      typeof id !== "number" ||
      (!thread.turns.length && !thread.draft && !thread.busy)
    )
      continue;
    const button = document.createElement("button");
    button.textContent = "Alert #" + id;
    button.onclick = async () => {
      const pending = detailRequest + 1;
      const incident = events.find((item) => item.id === id)?.incident;
      await details(
        incident ? events.filter((item) => item.incident === incident) : [],
        id,
        !!incident,
      );
      if (pending === detailRequest) $("chatTab")?.click();
    };
    list.append(button);
  }
  bindCase({ id: null }, serial, key);
  $("question").focus();
}
$("assistant").onclick = () => openAssistant();

function localCheck(thread) {
  if (!activity?.can_check) return false;
  if (activeCase.e.id === null) return !$("explain").checked;
  return /^(?:check )?(?:what['’]?s happening|what['’]?s going on|host status|threat news|security updates|incidents?|ip list|indicators|sensors|sensor status|watchdog)[?!.]*$/i.test(
    thread.draft.trim(),
  );
}

function agentEvidence(steps = []) {
  if (!steps.length) return "";
  return `<div class="agentEvidence"><strong>Local observations</strong>${steps.map((text) => `<p>${esc(text)}</p>`).join("")}</div>`;
}

async function readReview(response, thread, redraw) {
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) throw Error("Incomplete review");
      buffer += value;
      const lines = buffer.split("\n");
      buffer = lines.pop();
      for (const line of lines) {
        const { stage, text } = JSON.parse(line);
        if (stage === "error") return { error: text };
        if (stage === "answer") return { answer: text };
        if (stage === "observation") thread.steps.push(text);
        if (stage === "progress") thread.phase = text;
        redraw();
      }
    }
  } finally {
    reader.cancel().catch(() => {});
  }
}

function showBudget(thread) {
  if ($("agent")) {
    $("agent").disabled =
      thread.busy ||
      !thread.draft.trim() ||
      !activity?.can_check ||
      !!activity.disabled ||
      activity.remaining < 2 ||
      $("explain").checked;
    $("stopAgent").hidden = !thread.controller;
    $("agent").hidden = !!thread.controller;
    $("agentNote").textContent = thread.controller
      ? "Stopping cannot refund earlier requests."
      : activity?.disabled ||
        (activity?.remaining < 2
          ? "Two routine requests required."
          : `Uses up to ${Math.min(3, activity?.remaining ?? 3)} of ${activity?.remaining ?? "…"} remaining routine requests. Sends this question, selected observations and up to two earlier agent exchanges from this thread.`);
  }
  for (const button of document.querySelectorAll(".checkActions button"))
    button.disabled =
      thread.busy || !!thread.draft.trim() || !activity?.can_check;
  if (thread.controller) {
    $("cost").textContent = thread.phase;
    $("send").disabled = true;
    return;
  }
  if (localCheck(thread)) {
    $("cost").textContent = thread.busy
      ? "Checking local evidence…"
      : "Local check · 0 model requests";
    $("send").disabled = thread.busy || !thread.draft.trim();
    return;
  }
  const exempt = activity?.eventID === activeCase.e.id && activity?.high_risk;
  const blocked =
    !activity || activity.eventID !== activeCase.e.id
      ? "Checking request limit…"
      : activity.disabled ||
        (!exempt && activity.remaining === 0
          ? "Routine limit reached · resets at 00:00 UTC"
          : "");
  $("cost").textContent = thread.busy
    ? "Waiting for the provider…"
    : blocked ||
      (exempt
        ? "High risk · No daily cap · Provider charges apply"
        : `${activity.remaining} of ${activity.limit} routine requests left today`);
  $("send").disabled = thread.busy || !!blocked || !$("question").value.trim();
}

function bindCase(e, serial, key = e.id) {
  const host = e.id === null;
  activeCase = { e, serial };
  pollActivity();
  if (!host) showProgress(e);
  const thread = threads.get(key) || {
    turns: [],
    busy: false,
    draft: "",
    error: "",
  };
  if (host) threads.set(key, thread);
  $("caseChat").innerHTML = `
  <div class="activity"><strong id="chatModel"></strong><span id="chatPhase"></span></div>
  ${
    host
      ? `<div class="checkActions">
    <button>Check what's happening</button><button>Security updates</button><button>Threat news</button><button>Check sensors</button>
  </div>`
      : ""
  }
  <section id="messages" aria-live="polite"></section>
  <form id="askForm">
  <textarea rows="3" id="question" maxlength="1000" aria-label="Question for ALYA" placeholder="What evidence should I verify first?"></textarea>
  ${host ? '<label class="explain"><input type="checkbox" id="explain"> Ask model to explain this snapshot</label>' : ""}
  <div class="compose"><small id="cost" role="status"></small><button id="send" disabled>Send</button></div>
  ${host ? `<div class="agentControls"><button id="agent" type="button" disabled>Investigate with agent</button><button type="button" id="stopAgent" hidden>Stop review</button><small id="agentNote"></small></div>` : ""}
  <p class="muted">${host ? "Send runs a local check. With the explanation box selected, Send shares this question and a snapshot with your model. Threat headlines stay local." : "Model requests send your question, two recent model exchanges and an alert summary."} Keep secrets out. Chat clears on reload.</p>
  </form>`;
  function switchTab(chat) {
    $("caseChat").hidden = !chat;
    $("overview").hidden = chat;
    $("evidenceTab").setAttribute("aria-pressed", !chat);
    $("chatTab").setAttribute("aria-pressed", chat);
    if (chat) $("question").focus();
  }
  if (host) {
    $("question").placeholder = "Check what's happening on this server";
    $("agent").onclick = () => submit(true);
    $("stopAgent").onclick = () => thread.controller?.abort();
    $("explain").onchange = () => showBudget(thread);
    for (const button of document.querySelectorAll(".checkActions button")) {
      button.onclick = () => {
        if (thread.busy || thread.draft.trim()) return;
        $("explain").checked = false;
        thread.draft = button.textContent;
        draw();
        $("askForm").requestSubmit();
      };
    }
  } else {
    $("chatTab").onclick = () => switchTab(true);
    $("evidenceTab").onclick = () => switchTab(false);
  }
  function draw() {
    if (serial !== detailRequest) return;
    $("chatModel").textContent = activity?.model || "Model provider";
    $("chatPhase").textContent = thread.busy
      ? "Request in progress"
      : host
        ? key + " · Read-only checks"
        : why(e);
    $("messages").innerHTML =
      thread.turns
        .map(
          (t) =>
            `<p class="bubble own">${esc(t.question)}</p>${agentEvidence(t.steps)}<p class="bubble"><strong>${t.agent ? "Agent review" : t.local ? "Local check" : host ? "Host review" : "ALYA"} · ${t.time} UTC</strong>${esc(t.answer)}</p>`,
        )
        .join("") +
      (thread.busy
        ? `<p class="bubble own">${esc(thread.sent)}</p>${agentEvidence(thread.steps)}<progress aria-label="Waiting for response"></progress>`
        : "") +
      (thread.error ? `<p role="alert">${esc(thread.error)}</p>` : "");
    $("question").value = thread.draft;
    $("question").disabled = thread.busy;
    if (host) $("explain").disabled = thread.busy;
    showBudget(thread);
    $("messages").scrollTop = $("messages").scrollHeight;
  }
  activeCase.draw = draw;
  activeCase.thread = thread;
  $("question").oninput = () => {
    thread.draft = $("question").value;
    threads.set(key, thread);
    showBudget(thread);
  };
  $("question").onkeydown = (event) => {
    if (
      host &&
      event.key === "Enter" &&
      !event.shiftKey &&
      !event.isComposing
    ) {
      event.preventDefault();
      $("askForm").requestSubmit();
    }
  };
  $("askForm").onsubmit = (event) => {
    event.preventDefault();
    submit(false);
  };
  async function submit(agent) {
    if (thread.busy || $(agent ? "agent" : "send").disabled) return;
    const question = thread.draft.trim();
    if (
      /(?:vgl_api_|nvapi-|sk-|AIza|gsk_|hf_|gh[pousr]_|github_pat_)[a-z0-9_.=-]{8,}|(?:bearer|basic)\s+[a-z0-9+/_=.:-]{8,}/i.test(
        question,
      )
    ) {
      thread.error = "Remove credentials before sending.";
      draw();
      return;
    }
    const local = !agent && localCheck(thread);
    thread.steps = [];
    thread.phase = "Starting review…";
    thread.controller = agent ? new AbortController() : null;
    threads.set(key, thread);
    Object.assign(thread, { sent: question, busy: true, error: "", draft: "" });
    draw();
    try {
      const response = await fetch(
        host || local ? "/api/assistant" : "/api/events/" + e.id + "/chat",
        {
          method: "POST",
          signal: thread.controller?.signal,
          headers: {
            "Content-Type": "application/json",
            "X-Alya-Chat": "1",
            "X-Alya-Session": chatSession,
          },
          body: JSON.stringify({
            question,
            agent,
            explain: host && !local && !agent,
            history:
              (host && !agent) || local
                ? []
                : thread.turns
                    .filter((t) => (agent ? t.agent && !t.failed : !t.local))
                    .slice(-2)
                    .map((t) => ({
                      question: t.question,
                      answer: t.answer.slice(0, 800),
                    })),
          }),
        },
      );
      if (!response.ok) {
        thread.error = await response.text();
        thread.draft = question;
      } else if (agent) {
        const result = await readReview(response, thread, () => {
          if (
            activeCase?.serial === detailRequest &&
            activeCase.thread === thread
          )
            activeCase.draw();
        });
        thread.turns.push({
          question,
          agent,
          steps: thread.steps,
          failed: !!result.error,
          time: utc(Date.now()).slice(11),
          answer: result.answer || result.error,
        });
      } else
        thread.turns.push({
          question,
          local,
          time: utc(Date.now()).slice(11),
          answer: (await response.json()).answer,
        });
    } catch {
      if (agent) {
        const state = thread.controller.signal.aborted
          ? "Review stopped."
          : "Connection lost.";
        thread.turns.push({
          question,
          agent,
          failed: true,
          steps: thread.steps,
          time: utc(Date.now()).slice(11),
          answer: state + " Requests already reserved still count.",
        });
      } else {
        thread.error =
          "Connection lost. The request may have used a reservation.";
        thread.draft = question;
      }
    } finally {
      thread.controller = null;
      thread.busy = false;
      if (thread.turns.length > 100) thread.turns.shift();
      if (
        host &&
        activeCase?.serial === detailRequest &&
        activeCase.thread === thread
      )
        $("explain").checked = false;
      if (activeCase?.serial === detailRequest && activeCase.thread === thread)
        activeCase.draw();
      pollActivity();
    }
  }
  draw();
}
let chatSession;
let polling = false;
$("hostOnly").onclick = () => {
  range = "All time";
  navigate("Host findings");
  $("group").value = "event";
  render();
};
function renderActivity(a) {
  const h = a.host;
  const summary = $("coverageSummary");
  summary.textContent = `Files ${h.integrity} · TCP ${h.tcp} · Journal ${h.journal} (${h.entries})`;
  summary.classList.toggle(
    "coverageWarning",
    /unreadable|unavailable|error|empty|limit|partial/.test(
      summary.textContent,
    ),
  );
  $("hostReports").textContent =
    h.journal === "off"
      ? "Host journal collection is off. External reports are not being read."
      : `Matching ClamAV, Falco or Suricata reports in the scan window: ${h.reports || "none observed"}. Missing reports can mean a quiet system, missing software or restricted journal access. Host findings require local review.`;
  const sensors = a.health.sensors;
  const status = $("sensorStatus");
  status.hidden = !sensors;
  if (sensors) {
    status.classList.toggle("coverageWarning", sensors.state !== "running");
    status.textContent = sensors.checked
      ? `Falco ${sensors.falco} · Suricata ${sensors.suricata} · checked ${utc(sensors.checked * 1000)} UTC. Container state only. Verify alert delivery separately.`
      : "Sensor watchdog " + sensors.state + ". Check alya-watchdog.timer.";
  }
  const health = $("health");
  health.hidden = a.health.ready;
  health.textContent = a.health.problems.join(" ");

  const journal = {
    disabled: "SSH reader off",
    waiting: "SSH check pending",
    empty: "No recent SSH entries visible",
    error: "SSH check failed. Check service logs.",
    limit: "SSH entry limit reached. Check coverage.",
    partial: "Some SSH entries were unreadable.",
    read:
      fmt(a.journal_entries) +
      " SSH " +
      (a.journal_entries === 1 ? "entry" : "entries") +
      " read",
  };
  const warning = ["error", "limit", "partial"].includes(a.journal);
  const phase = a.phase + (a.event == null ? "" : " · #" + a.event);
  const last = a.last_scan.startsWith("0001")
    ? "First scan underway"
    : "Last scan " +
      utc(a.last_scan) +
      " UTC · " +
      a.findings +
      (a.findings === 1 ? " source group" : " source groups");
  $("scan").textContent =
    phase +
    " · " +
    (a.last_scan.startsWith("0001")
      ? "First scan underway"
      : "Last scan " + utc(a.last_scan).slice(11) + " UTC") +
    (warning || summary.classList.contains("coverageWarning")
      ? " · Check coverage"
      : "");
  $("scan").classList.toggle(
    "coverageWarning",
    warning || summary.classList.contains("coverageWarning"),
  );
  const balance =
    a.disabled || a.remaining + " / " + a.limit + " routine requests left";
  $("activity").innerHTML = `<strong>${icon("pulse")}${esc(phase)}</strong>
 <span>Every ${esc(a.interval)}</span>
 <span>${esc(last)}</span>
 <span class="${warning ? "coverageWarning" : ""}">${esc(journal[a.journal])}</span>
 <span class="balance">${esc(balance)}</span>`;
}

async function pollActivity() {
  if (polling || document.hidden) return;
  polling = true;
  try {
    const eventID =
      $("drawer").open && activeCase?.serial === detailRequest
        ? activeCase.e.id
        : null;
    const r = await fetch(
      "/api/activity" + (eventID == null ? "" : "?event=" + eventID),
      { signal: AbortSignal.timeout(10000) },
    );
    if (!r.ok) throw Error();
    const previous = activity;
    activity = await r.json();
    chatSession ??= activity.chat_session;
    activity.eventID = eventID;
    const a = activity;
    $("assistant").hidden = !a.can_check;
    renderActivity(a);
    const state = activeCase;
    if ($("drawer").open && state?.serial === detailRequest) {
      showBudget(state.thread);
      $("chatModel").textContent = a.model;
      if (state.e.id === null) return;
      showProgress(state.e);
      if (
        previous?.event === state.e.id ||
        a.event === state.e.id ||
        previous?.last_scan !== a.last_scan
      ) {
        const res = await fetch("/api/events/" + state.e.id, {
          signal: AbortSignal.timeout(10000),
        });
        if (res.ok) {
          const latest = await res.json();
          if (state.serial === detailRequest) {
            state.e = latest;
            showProgress(latest);
          }
        }
      }
    }
  } catch {
    $("coverageSummary").textContent = "Host monitoring · status unknown";
    $("sensorStatus").hidden = true;
    $("hostReports").textContent = "";
    activity = null;
    $("health").hidden = false;
    $("health").textContent =
      "Monitoring status unknown. Check the ALYA service.";
    $("scan").textContent = $("activity").textContent =
      "Scan status unavailable";
    if (activeCase?.serial === detailRequest) showBudget(activeCase.thread);
  } finally {
    polling = false;
  }
}
pollActivity();
setInterval(pollActivity, 4000);

function bindVigil(e) {
  const panel = $("vigil");
  if (e.vigil_case) {
    panel.textContent = "Vigil case · " + e.vigil_case;
    return;
  }
  if (e.vigil_state === "reserved") {
    panel.textContent =
      "Vigil submission pending or unconfirmed. Check Vigil before taking further action.";
    return;
  }
  if (!e.can_send_vigil) return;
  const button = document.createElement("button");
  const proposed = events.find((x) => x.id === e.id)?.incident.suggest === e.id;
  button.textContent = proposed
    ? "Approve restricted Vigil case for #" + e.id
    : "Create restricted Vigil case";
  button.id = "sendVigil";
  panel.append(button);
  button.onclick = async () => {
    if (
      !window.confirm(
        "Send alert #" +
          e.id +
          ", receipt time, risk score and priority to Vigil for the configured reader? Evidence and chats stay here.",
      )
    )
      return;
    button.disabled = true;
    button.textContent = "Opening case…";
    try {
      const r = await fetch("/api/events/" + e.id + "/vigil", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Alya-Vigil": "1" },
        body: JSON.stringify({ confirm: true, created_at: e.created_at }),
      });
      if (!r.ok) {
        panel.textContent = await r.text();
        return;
      }
      panel.textContent = "Vigil case · " + (await r.json()).case_id;
    } catch {
      panel.textContent = "Connection lost. Check Vigil and reopen the alert.";
    }
  };
}
