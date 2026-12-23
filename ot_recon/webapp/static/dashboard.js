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
  const local = page === "settings" || page === "workflows";
  $("reload").hidden = $("dashboard-status").hidden = local;
  if (!local) {
    if (!catalog) loadDashboard();
    else paintPage();
  }
}

function invalidateDashboard() {
  catalog = null;
  revision++;
  requestId++;
  if (!$("reload").hidden) loadDashboard();
}

async function loadDashboard() {
  const current = ++revision;
  requestId++;
  $("dashboard-status").textContent = "Reading local history...";
  for (const id of ["metrics","recent-chart","latest-actions","chart","trend-table","report-table","explore-result"]) {
    $(id).replaceChildren();
  }
  for (const id of ["prepare-report","explore-source","report-source","series","severity"]) $(id).disabled = true;
  try {
    const data = await api("/api/dashboard?limit=" + preferences.limit);
    if (current !== revision) return;
    catalog = data;
    const {snapshots, skipped, total} = data;
    $("dashboard-status").textContent = [
      total ? snapshots.length + " of " + total + " snapshots shown" : "No saved snapshots yet. Use Workflows to analyze a capture.",
      skipped.length ? "Unreadable files skipped: " + skipped.join(", ") : ""
    ].filter(Boolean).join(" / ");
    for (const id of ["explore-source", "report-source"]) {
      const select = $(id);
      const previous = select.value;
      select.replaceChildren();
      for (const row of snapshots) option(select, row.name, row.name + " / " + source(row));
      if (snapshots.some(r => r.name === previous)) select.value = previous;
      select.disabled = !snapshots.length;
    }
    $("prepare-report").disabled = !snapshots.length;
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
                                  ["Snapshot files", catalog.total], ["HTML files", reports.length]]) {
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
  } else if (page === "explorer") loadInventory();
  else if (page === "trends") paintTrends();
  else if (page === "reports") {
    const box = $("report-table");
    box.replaceChildren();
    table("Report library", ["File", "Modified (local)", "Size", "Action"], reports,
      r => [r.name, new Date(r.modified).toLocaleString(), r.bytes.toLocaleString() + " B",
            buttons({Download: () => downloadReport(r.name)})], box);
    if (!reports.length) box.append(element("p", "No HTML files yet. Prepare a report above."));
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

function explore(name) {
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
    const {hosts} = await api("/api/dashboard/inventory?name=" + encodeURIComponent(name));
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
    };
    severity.onchange();
  } catch (err) {
    if (current === requestId) box.replaceChildren(element("p", err.message));
  }
}

async function downloadReport(name) {
  const status = $("download-status");
  status.textContent = "Preparing download...";
  try {
    const response = await fetch("/api/dashboard/report?name=" + encodeURIComponent(name),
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
    prepare("report", {snapshot:row.path, baseline:""});
  }
};
$("prepare-demo").onclick = () => prepare("demo");
$("registry").onclick = () => prepare("assets", {"asset-action":"list"});
$("explore-source").onchange = loadInventory;
$("series").onchange = paintTrends;
$("reload").onclick = invalidateDashboard;
window.addEventListener("hashchange", () => {
  if (location.hash.slice(1) !== page) showPage(location.hash.slice(1));
});
applyPreferences();
showPage(location.hash.slice(1));
