// Dashboard reads persisted data only. Every job still requires form submission.
const links = [...$("sidebar").querySelectorAll("a")];
const pages = new Map(links.map(link => [link.hash.slice(1), link.textContent]));
const preferenceKey = "ot-recon.workspace.v1";
const defaults = {theme:"dark", page:"overview", limit:"30", rows:"50"};
const preferences = {...defaults};
let catalog;
let revision = 0;
let requestId = 0;
let page;

function option(select, value, label) {
  const item = element("option", label);
  item.value = value;
  select.append(item);
}

for (const [id, title] of pages) option($("pref-page"), id, title);
try {
  const saved = JSON.parse(localStorage.getItem(preferenceKey));
  for (const key of Object.keys(defaults)) {
    if ([...$("pref-" + key).options].some(o => o.value === saved?.[key])) preferences[key] = saved[key];
  }
} catch { /* Storage may be disabled. */ }

function applyPreferences() {
  for (const [key, value] of Object.entries(preferences)) $("pref-" + key).value = value;
  document.documentElement.classList.toggle("light", preferences.theme === "light");
  pageSize = Number(preferences.rows);
}

function savePreferences(values) {
  const changed = values.limit !== preferences.limit || values.rows !== preferences.rows;
  Object.assign(preferences, values);
  applyPreferences();
  try {
    localStorage.setItem(preferenceKey, JSON.stringify(preferences));
    $("saved").textContent = "Preferences saved.";
  } catch {
    $("saved").textContent = "Browser storage unavailable. Applied to this page only.";
  }
  if (changed) invalidateDashboard();
}

$("preferences").onsubmit = event => {
  event.preventDefault();
  savePreferences(Object.fromEntries(Object.keys(defaults).map(k => [k, val("pref-" + k)])));
};
$("defaults").onclick = () => savePreferences(defaults);
$("theme").onclick = () => savePreferences({...preferences, theme:preferences.theme === "dark" ? "light" : "dark"});

function navigate(id) {
  if (location.hash !== "#" + id) location.hash = id;
  showPage(id);
}

function showPage(id) {
  page = pages.has(id) ? id : preferences.page;
  for (const [key] of pages) $(key).hidden = key !== page;
  for (const link of links) {
    if (link.hash === "#" + page) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  $("page-title").textContent = pages.get(page);
  $("page-title").focus();
  document.title = pages.get(page) + " | OT-Recon";
  stopJobCenter();
  monitorPage(page === "monitor");
  const local = page === "monitor" || page === "settings" || page === "workflows";
  $("reload").hidden = $("dashboard-status").hidden = local;
  if (page === "job-center") {
    loadJobCenter();
  } else if (!local) {
    if (!catalog) loadDashboard();
    else paintPage();
  }
}

function invalidateDashboard() {
  catalog = null;
  revision++;
  requestId++;
  if (page === "job-center") loadJobCenter();
  else if (!$("reload").hidden) loadDashboard();
}

async function loadDashboard() {
  const current = ++revision;
  resetRegistry();
  resetGovernance();
  resetQuality();
  resetFindings();
  $("map-view").replaceChildren();
  $("map-playback").disabled = $("map-export").disabled = $("map-source").disabled = true;
  $("link-snapshot").disabled = true;
  requestId++;
  $("dashboard-status").textContent = "Reading local history...";
  for (const id of ["metrics","recent-chart","latest-actions","chart","trend-table","report-table","explore-result"]) {
    $(id).replaceChildren();
  }
  for (const id of ["prepare-report","quality-source","explore-source","report-source","series","severity"]) $(id).disabled = true;
  try {
    const data = await api("/api/dashboard?limit=" + preferences.limit);
    if (current !== revision) return;
    catalog = data;
    const {snapshots, skipped, total} = data;
    $("dashboard-status").textContent = [
      total ? snapshots.length + " of " + total + " snapshots shown" : "No saved snapshots yet. Use Workflows to analyze a capture.",
      skipped.length ? "Unreadable files skipped: " + skipped.join(", ") : ""
    ].filter(Boolean).join(" / ");
    for (const id of ["explore-source", "report-source", "quality-source", "finding-source", "map-source"]) {
      const select = $(id);
      const previous = select.value;
      select.replaceChildren();
      for (const row of snapshots) option(select, row.name, row.name + " / " + source(row));
      if (snapshots.some(r => r.name === previous)) select.value = previous;
      else if (id === "map-source") select.value = (snapshots.find(r => r.communication_count > 0)
        || snapshots.find(r => r.communication_count === 0) || snapshots[0])?.name || "";
      select.disabled = !snapshots.length;
    }
    $("link-snapshot").disabled = $("prepare-report").disabled = !snapshots.length;
    const series = $("series");
    const selected = series.value;
    series.replaceChildren();
    option(series, "", "All runs");
    for (const value of new Set(snapshots.map(source))) option(series, value, value);
    if (snapshots.some(r => source(r) === selected)) series.value = selected;
    series.disabled = !snapshots.length;
    paintPage();
  } catch (err) {
    if (current === revision) $("dashboard-status").textContent = "Dashboard unavailable. " + err.message;
  }
}

function source(row) {
  return [row.mode, row.target || "Unknown target"].join(" / ");
}

function paintPage() {
  const {snapshots, reports} = catalog;
  if (page === "overview") {
    const latest = snapshots[0];
    $("metrics").replaceChildren();
    for (const [label, value] of [["Latest hosts", latest?.hosts], ["High or critical", latest?.high],
                                  ["Snapshot files", catalog.total], ["report files", reports.length]]) {
      const tile = element("div");
      tile.append(element("span", label), element("strong", value ?? "-"));
      $("metrics").append(tile);
    }
    chart($("recent-chart"), snapshots.slice(0, 6));
    $("latest-actions").replaceChildren();
    if (latest) {
      $("latest-actions").append(element("p", latest.name + " / " + source(latest)));
      if (latest.unrated) $("latest-actions").append(element("p", "Hosts without a recognized severity: " + latest.unrated));
      $("latest-actions").append(snapshotActions(latest.path));
    }
  } else if (page === "topology") loadTopology();
  else if (page === "quality") loadQuality();
  else if (page === "findings") loadFindings();
  else if (page === "explorer") showExplorer(!$("persistent-assets").hidden);
  else if (page === "trends") paintTrends();
  else if (page === "governance") loadGovernance(snapshots);
  else if (page === "reports") loadArtifacts(reports);
}

let libraryRequest = 0;
async function loadArtifacts(reports = catalog.reports) {
  const ticket = ++libraryRequest;
  const current = revision;
  const container = $("report-table");
  const fields = ["collection", "format", "integrity"].map(key => $("artifact-" + key));
  for (const field of fields) field.onchange = null;
  container.replaceChildren();
  $("artifact-storage").textContent = "Reading output files...";
  try {
    const data = await api("/api/artifacts");
    if (ticket !== libraryRequest || current !== revision || page !== "reports") return;
    const rows = data.artifacts;
    if (!rows) throw new Error("Artifact API unavailable.");
    const total = rows.reduce((sum, row) => sum + row.bytes, 0);
    const archived = rows.filter(row => row.archived).length;
    $("artifact-storage").textContent = rows.length + " files / " + total.toLocaleString() +
      " B including " + archived + " archived. Archiving keeps files on disk. No automatic deletion.";
    function render() {
      const collection = val("artifact-collection") || "active";
      const format = val("artifact-format"), integrity = val("artifact-integrity");
      const selected = rows.filter(row =>
        (collection === "all" || row.archived === (collection === "archived")) &&
        (!format || row.format === format) && (!integrity || row.status === integrity));
      container.replaceChildren();
      table("Artifacts", ["File / metadata", "Source", "Modified (local)", "Size", "Integrity", "Actions"],
        selected, row => [details(row.name, row),
          [row.command, row.site, row.snapshot].filter(Boolean).join(" / ") || "Unknown",
          new Date(row.modified).toLocaleString(), row.bytes.toLocaleString() + " B",
          row.status + (row.archived ? " (archived)" : ""), artifactActions(row)], container);
      if (!selected.length) container.append(element("p", "No files in this selection."));
    }
    for (const field of fields) field.onchange = render;
    render();
  } catch (err) {
    if (ticket !== libraryRequest || current !== revision || page !== "reports") return;
    $("artifact-storage").textContent = err.message + " Showing report downloads only.";
    const box = $("report-table");
    box.replaceChildren();
    table("Report library", ["File", "Modified (local)", "Size", "Action"], reports,
      r => [r.name, new Date(r.modified).toLocaleString(), r.bytes.toLocaleString() + " B",
            buttons({Download: () => downloadReport(r.name)})], box);
    if (!reports.length) box.append(element("p", "No report files yet. Prepare a report above."));
  }
}

function chart(box, rows) {
  box.replaceChildren();
  if (!rows.length) return box.append(element("p", "No observations available."));
  box.append(element("p", "Observed hosts / High or critical", "legend"));
  const max = Math.max(1, ...rows.map(r => r.hosts));
  for (const row of [...rows].reverse()) {
    const line = element("button", undefined, "bar-row");
    line.title = "Explore " + row.name + " / " + source(row);
    const track = element("span", undefined, "track");
    for (const count of [row.hosts, row.high]) {
      const bar = element("span");
      bar.style.width = (count / max * 100) + "%";
      track.append(bar);
    }
    line.append(element("span", row.timestamp), track, element("strong", row.hosts + " / " + row.high));
    line.onclick = () => explore(row.name);
    box.append(line);
  }
}

async function loadTopology(replay = false) {
  const current = ++requestId;
  const name = val("map-source");
  const box = $("map-view");
  const baseline = $("map-against");
  if (!replay) {
    baseline.replaceChildren();
    option(baseline,"","Automatic matching history");
    for (const row of catalog.snapshots)
      if (row.name !== name && row.communication_count != null) option(baseline,row.name,row.name);
  }
  $("map-single").hidden = !replay;
  $("map-export").textContent = replay ? "Prepare playback export" : "Prepare HTML export";
  $("map-playback").disabled = $("map-export").disabled = true;
  if (!name) return box.replaceChildren(element("p", "No saved snapshots available."));
  box.replaceChildren(element("p", "Loading recorded communications…"));
  try {
    const params = new URLSearchParams({name});
    const against = baseline.value, limit = val("map-limit");
    if (replay) {
      if (against) params.set("against",against);
      params.set("limit",limit);
    }
    const data = await api("/api/dashboard/"+(replay ? "playback" : "topology")+"?"+params);
    if (current !== requestId || page !== "topology") return;
    if (replay) renderPlayback(box,data);
    else renderTopology(box, data);
    $("map-export").disabled = !replay && !data.communications;
    const path = file => catalog.snapshots.find(r => r.name === file)?.path || "";
    $("map-export").onclick = () => prepare("history", replay ? {
      "history-action":"playback", playback:path(name), against:path(against), limit, "migration-out":""
    } : {"history-action":"topology", "topology-file":path(name), "migration-out":""});
  } catch (err) {
    if (current === requestId) box.replaceChildren(element("p", err.message));
  } finally {
    if (current === requestId) $("map-playback").disabled = false;
  }
}

$("map-source").onchange = $("map-single").onclick = () => loadTopology();
$("map-playback").onclick = () => loadTopology(true);

function explore(name) {
  $("persistent-assets").hidden = true;
  $("explore-source").value = name;
  $("severity").value = "";
  navigate("explorer");
}

function paintTrends() {
  const selected = $("series").value;
  const rows = catalog.snapshots.filter(r => !selected || source(r) === selected);
  chart($("chart"), rows);
  const box = $("trend-table");
  box.replaceChildren();
  table("Run history", ["Snapshot", "Source", "Hosts", "High or critical", "Unrated", "Actions"], rows,
    (r) => {
      const prior = rows[rows.indexOf(r) + 1];
      const actions = {Explore: () => explore(r.name)};
      if (r.communication_count != null) actions.Topology = () => {
        $("map-source").value = r.name;
        navigate("topology");
      };
      if (prior) actions.Compare = () => prepare("diff", {from:prior.path, to:r.path});
      return [r.name, source(r), r.hosts, r.high, r.unrated, buttons(actions)];
    }, box);
}

async function loadInventory() {
  const current = ++requestId;
  const box = $("explore-result");
  const severity = $("severity");
  severity.disabled = true;
  severity.onchange = null;
  const name = val("explore-source");
  if (!name) return box.replaceChildren(element("p", "No readable snapshot selected."));
  box.replaceChildren(element("p", "Loading inventory..."));
  try {
    const {hosts, mode, communications} = await api("/api/dashboard/inventory?name=" + encodeURIComponent(name));
    if (current !== requestId) return;
    const level = h => String(h.risk_severity || "Unrated");
    severity.replaceChildren();
    option(severity, "", "All severities");
    for (const value of new Set(hosts.map(level))) option(severity, value, value);
    severity.disabled = false;
    severity.onchange = () => {
      box.replaceChildren();
      const rows = hosts.filter(h => !severity.value || level(h) === severity.value);
      table("Observed assets", ["Address", "Type", "Vendor", "Model", "Firmware", "Severity", "Details"], rows,
        h => [h.ip, h.type, h.vendor, h.model, h.firmware, level(h), details("Inspect", h)], box);
      componentTable(rows, box);
      if (mode === "passive") communicationTable(communications, box);
    };
    severity.onchange();
  } catch (err) {
    if (current === requestId) box.replaceChildren(element("p", err.message));
  }
}

function artifactActions(row) {
  const actions = {
    Download: () => downloadReport(row.name, row.version),
    Verify: () => changeArtifact(row, "verify"),
  };
  if (row.source_path) actions.Regenerate = () => {
    if (row.command === "history" && row.format === "html") return prepare("history", {
      "history-action":"topology", "topology-file":row.source_path, "migration-out":""
    });
    $("nodiff").checked = false;
    prepare("report", {snapshot:row.source_path, baseline:""});
  };
  if (row.archived) {
    actions.Restore = () => changeArtifact(row, "restore");
    if (row.generated && row.status === "verified") actions.Delete = () => changeArtifact(row, "delete");
  } else actions.Archive = () => changeArtifact(row, "archive");
  return buttons(actions);
}

async function changeArtifact(row, action) {
  const status = $("download-status");
  const body = {name:row.name, version:row.version, action};
  if (action === "verify") {
    const digest = prompt("Optional trusted SHA-256 for " + row.name + ". Leave blank for local checks.");
    if (digest === null) return;
    if (digest.trim()) body.expected = digest.trim();
  } else if (action === "delete") {
    body.confirmation = prompt("Permanently delete this file? Type its exact name: " + row.name);
    if (body.confirmation !== row.name) return;
  } else if (action === "archive" && !confirm("Archive " + row.name + " in the library?")) return;
  status.textContent = "Processing " + row.name + "...";
  try {
    const result = await api("/api/artifacts", {method:"POST", body:JSON.stringify(body)});
    status.textContent = row.name + " / " + (action === "archive" ? "archived" :
      action === "restore" ? "restored" : result.status) +
      (action === "verify" && result.manifest_valid ? " / ZIP manifest valid" : "");
    if (action === "delete") invalidateDashboard();
    else if (page === "reports" && catalog) await loadArtifacts();
  } catch (err) { status.textContent = err.message; }
}

async function downloadReport(name, version) {
  const status = $("download-status");
  status.textContent = "Preparing download...";
  try {
    const url = version ? "/api/artifacts/download?name=" + encodeURIComponent(name) +
      "&version=" + encodeURIComponent(version) : "/api/dashboard/report?name=" + encodeURIComponent(name);
    const response = await fetch(url,
      {headers:{"X-OT-Token":token}});
    if (!response.ok) throw new Error("Report unavailable. Refresh the dashboard.");
    const link = element("a");
    link.href = URL.createObjectURL(await response.blob());
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    status.textContent = "Download requested for " + name;
  } catch (err) { status.textContent = err.message; }
}

$("prepare-report").onclick = () => {
  const row = catalog.snapshots.find(r => r.name === val("report-source"));
  if (row) {
    $("nodiff").checked = false;
    prepare("report", {snapshot:row.path, baseline:"", format:val("report-format")});
  }
};
$("prepare-demo").onclick = () => prepare("demo", {format:val("report-format")});
$("link-snapshot").onclick = () => {
  const row = catalog?.snapshots.find(r => r.name === val("explore-source"));
  if (row) prepare("assets", {"asset-action":"reconcile", snapshot:row.path, keep:""});
};
$("explore-source").onchange = loadInventory;
$("series").onchange = paintTrends;
$("reload").onclick = invalidateDashboard;
window.addEventListener("hashchange", () => {
  if (location.hash.slice(1) !== page) showPage(location.hash.slice(1));
});
applyPreferences();
showPage(location.hash.slice(1));
