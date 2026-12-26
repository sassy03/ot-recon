// Only fetch the selected snapshot. Ignore replies from superseded selections.
let qualityRequest = 0;
const qualityFields = {vendor:"Vendor", model:"Model", firmware:"Firmware", serial_number:"Serial number", mac:"MAC"};
const qualityStates = ["observed", "inferred", "recorded", "missing", "conflict"];

function resetQuality() {
  qualityRequest++;
  $("quality-body").hidden = $("quality-open").disabled = true;
  $("quality-filter").onchange = null;
  for (const key of ["summary", "matrix", "hosts", "queue", "filter", "status"]) {
    $("quality-" + key).replaceChildren();
  }
}

async function loadQuality() {
  resetQuality();
  const name = val("quality-source");
  const ticket = qualityRequest, version = revision;
  const active = () => ticket === qualityRequest && version === revision && page === "quality";
  const status = $("quality-status");
  status.textContent = name ? "Reading saved evidence..." : "Select a saved snapshot to review.";
  if (!name) return;
  try {
    const data = await api("/api/dashboard/quality?name=" + encodeURIComponent(name));
    if (!active()) return;
    renderQuality(data);
    status.textContent = data.assets.length ? "Saved evidence only. No checks were rerun." : "No hosts in this snapshot.";
    $("quality-open").disabled = false;
    $("quality-body").hidden = !data.assets.length;
  } catch (err) {
    if (active()) status.textContent = "Quality unavailable. " + err.message;
  }
}

function qualityList(rows) {
  const list = element("ul");
  for (const row of rows) list.append(element("li", row));
  return list;
}

function qualityDetail(asset) {
  const panel = element("details");
  panel.append(element("summary", "Inspect evidence"));
  for (const [field, label] of Object.entries(qualityFields)) {
    const attr = asset.attributes[field];
    panel.append(element("p", label + " / " + attr.state + (attr.value ? " / " + attr.value : "")));
    if (attr.evidence.length) panel.append(qualityList(attr.evidence.map(row =>
      [row.source, row.kind, row.value].filter(Boolean).join(" / "))));
  }
  if (asset.checks.length) panel.append(element("strong", "Recorded checks"),
    qualityList(asset.checks.map(row => [row.check, row.status, row.detail].filter(Boolean).join(" / "))));
  if (asset.gaps.length) panel.append(element("strong", "Assessment gaps"), qualityList(asset.gaps));
  if (Object.keys(asset.conflicts).length) panel.append(element("strong", "Conflicts", "attention"),
    qualityList(Object.entries(asset.conflicts).map(([key, values]) => key + " / " + values.join(" vs "))));
  return panel;
}

function renderQuality(data) {
  const summary = $("quality-summary");
  const cards = element("div");
  cards.id = "quality-cards";
  for (const [label, count] of [["Hosts", data.assets.length], ["Hosts with conflicts", data.conflicted_hosts],
    ["Full coverage", data.coverage.full], ["Saved pending findings", data.pending]]) {
    const tile = element("div", label);
    tile.append(element("strong", count));
    cards.append(tile);
  }
  summary.append(cards);
  if (!data.scan_coverage_recorded) summary.append(element("p", "Scan coverage unavailable.", "attention"));
  if (data.incomplete_reviews) summary.append(element("p",
    "Review data missing or incomplete for " + data.incomplete_reviews + " host(s). Pending totals may be incomplete.", "attention"));
  if (data.gaps.length) summary.append(element("h3", "Scan gaps"), qualityList(data.gaps));
  if (data.notes.length) {
    const notes = element("details");
    notes.append(element("summary", "Assessment notes"), qualityList(data.notes));
    summary.append(notes);
  }

  const filter = $("quality-filter");
  const filters = new Map();
  function add(key, title, matches, count = data.assets.filter(matches).length) {
    option(filter, key, title + " (" + count + ")");
    filters.set(key, matches);
  }
  add("all", "All hosts", () => true);
  add("conflicts", "Evidence conflicts", a => Object.keys(a.conflicts).length);
  add("missing", "Missing identity fields", a => Object.values(a.attributes).some(v => v.state === "missing"));
  add("gaps", "Assessment gaps", a => a.gaps.length);
  add("pending", "Pending findings", a => a.reviews.length);
  add("unknown", "Incomplete review data", a => !a.review_complete);
  const breakdown = [];
  for (const key of ["full", "partial", "limited", "n/a", "unknown"]) {
    breakdown.push(key + " " + data.coverage[key]);
    add("coverage-" + key, "Coverage / " + key, a => a.coverage === key, data.coverage[key]);
  }
  summary.append(element("p", "Coverage / " + breakdown.join("   |   ")));
  const grid = element("table");
  const head = grid.createTHead().insertRow();
  for (const name of ["Attribute", ...qualityStates]) head.append(element("th", name[0].toUpperCase() + name.slice(1)));
  const body = grid.createTBody();
  for (const [field, label] of Object.entries(qualityFields)) {
    const row = body.insertRow();
    row.append(element("th", label));
    for (const state of qualityStates) {
      const count = data.matrix[field][state], key = field + "-" + state;
      add(key, label + " / " + state, a => a.attributes[field].state === state, count);
      const button = element("button", count);
      button.disabled = !count;
      button.setAttribute("aria-label", label + " / " + state + " / " + count);
      button.onclick = () => {
        filter.value = key;
        filter.onchange();
        filter.focus();
        filter.scrollIntoView({block:"center"});
      };
      row.insertCell().append(button);
    }
  }
  $("quality-matrix").append(grid);
  filter.onchange = () => {
    const box = $("quality-hosts");
    box.replaceChildren();
    table("Hosts", ["Host", "Coverage", "Missing", "Conflicts", "Gaps", "Pending", "Detail"],
      data.assets.filter(filters.get(filter.value)), a => [
        [a.ip, a.type, a.zone].filter(Boolean).join(" / "), a.coverage,
        Object.keys(qualityFields).filter(f => a.attributes[f].state === "missing").map(f => qualityFields[f]).join(", ") || "-",
        Object.keys(a.conflicts).join(", ") || "-", a.gaps.length,
        a.review_complete ? a.reviews.length : a.reviews.length + " saved (incomplete)", qualityDetail(a)
      ], box);
  };
  filter.onchange();
  const queue = data.assets.flatMap(a => a.reviews.map(review => ({ip:a.ip, ...review})));
  if (queue.length) table("Pending findings", ["Host", "Severity", "Finding", "Reason"], queue,
    r => [r.ip, r.severity, [...new Set([r.rule, r.cve, r.finding, r.slot && "Slot " + r.slot].filter(Boolean))].join(" / "), r.reason],
    $("quality-queue"));
  else $("quality-queue").append(element("p", data.incomplete_reviews ?
    "No pending entries saved. Review data is incomplete." : "No pending findings recorded."));
}

$("quality-source").onchange = loadQuality;
$("quality-open").onclick = () => explore(val("quality-source"));
