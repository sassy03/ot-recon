// Only fetch the selected snapshot. Ignore replies from superseded selections.
let qualityRequest = 0;
const qualityFields = {vendor:"Vendor", model:"Model", firmware:"Firmware", serial_number:"Serial number", mac:"MAC"};
const qualityStates = ["observed", "inferred", "recorded", "missing", "conflict"];

function resetQuality() {
  qualityRequest++;
  closeDecision();
  $("decision-filter").onchange = null;
  $("decision-filter").replaceChildren();
  $("decision-status").textContent = "";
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
    ["Full coverage", data.coverage.full], ["Original review requests", data.pending]]) {
    const tile = element("div", label);
    tile.append(element("strong", count));
    cards.append(tile);
  }
  summary.append(cards);
  if (data.carry_warning) summary.append(element("p", data.carry_warning, "attention"));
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
  add("pending", "Review requested by assessment", a => a.reviews.length);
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
    table("Hosts", ["Host", "Coverage", "Missing", "Conflicts", "Gaps", "Requested", "Detail"],
      data.assets.filter(filters.get(filter.value)), a => [
        [a.ip, a.type, a.zone].filter(Boolean).join(" / "), a.coverage,
        Object.keys(qualityFields).filter(f => a.attributes[f].state === "missing").map(f => qualityFields[f]).join(", ") || "-",
        Object.keys(a.conflicts).join(", ") || "-", a.gaps.length,
        a.review_complete ? a.reviews.length : a.reviews.length + " saved (incomplete)", qualityDetail(a)
      ], box);
  };
  filter.onchange();
  if (Array.isArray(data.findings)) {
    renderDecisions(data);
    return;
  }
  $("decision-filter").disabled = true;
  $("decision-status").textContent = data.journal_error || "Saved review requests only.";
  const queue = data.assets.flatMap(a => a.reviews.map(review => ({ip:a.ip, ...review})));
  if (queue.length) table("Pending findings", ["Host", "Severity", "Finding", "Reason"], queue,
    r => [r.ip, r.severity, [...new Set([r.rule, r.cve, r.finding, r.slot && "Slot " + r.slot].filter(Boolean))].join(" / "), r.reason],
    $("quality-queue"));
  else $("quality-queue").append(element("p", data.incomplete_reviews ?
    "No pending entries saved. Review data is incomplete." : "No pending findings recorded."));
}

$("quality-source").onchange = loadQuality;
$("quality-open").onclick = () => explore(val("quality-source"));

const decisionLabels = {
  pending:"Pending", unreviewed:"Unreviewed", confirmed:"Confirmed",
  not_applicable:"Not applicable", false_positive:"False positive",
  needs_evidence:"Needs evidence", reopened:"Reopened"
};

function openDecision(row) {
  return ["pending", "needs_evidence", "reopened"].includes(row.state);
}

function findingTitle(row) {
  return [...new Set([row.rule, row.cve, row.finding, row.slot && "Slot " + row.slot].filter(Boolean))].join(" / ");
}

function closeDecision() {
  const form = $("decision-form");
  form.hidden = true;
  form.onsubmit = null;
  $("decision-context").replaceChildren();
  $("decision-note").value = "";
  $("decision-error").textContent = "";
  $("decision-cancel").disabled = $("decision-save").disabled = false;
  $("decision-state").disabled = $("decision-note").disabled = false;
}

function inheritedLabel(row) {
  if (!row.carry) return "";
  return row.carry.reasons.length && row.carry.source.state !== row.state ? "Reopened by evidence" : "Carried forward";
}

function renderDecisions(data, previous, message = "") {
  const rows = data.findings;
  const filter = $("decision-filter");
  const box = $("quality-queue");
  const choices = new Map([
    ["open", ["Open reviews", openDecision]],
    ["closed", ["Completed", r => (r.history.length || r.carry) && !openDecision(r)]],
    ["carried", ["Carried forward", r => inheritedLabel(r) === "Carried forward"]],
    ["changed", ["Reopened by evidence", r => inheritedLabel(r) === "Reopened by evidence"]],
    ["all", ["All findings", () => true]]
  ]);
  const count = rows.filter(openDecision).length;
  $("decision-status").textContent = message + count + " open reviews / " +
    rows.filter(r => r.history.length).length + " decided here / " +
    rows.filter(r => r.carry).length + " linked to earlier decisions / " + rows.length + " total";
  filter.disabled = !rows.length;
  filter.replaceChildren();
  for (const [key, [title, predicate]] of choices) {
    option(filter, key, title + " (" + rows.filter(predicate).length + ")");
  }
  filter.value = previous || (count ? "open" : "all");
  filter.onchange = () => {
    box.replaceChildren();
    const visible = rows.filter(choices.get(filter.value)[1]);
    if (!visible.length) {
      box.append(element("p", rows.length ? "No matching findings. Choose All findings to see the full list." :
        "No individual findings available in this snapshot."));
      return;
    }
    table("Findings", ["Host", "Severity", "Finding", "Review reason", "Disposition", "Action"], visible,
      row => [row.ip, row.severity, row.id ? "#" + (row.index + 1) + " / " + findingTitle(row) : findingTitle(row), [row.reason, ...(row.carry?.reasons || [])].filter(Boolean).join(" / ") || "-",
        [decisionLabels[row.state], inheritedLabel(row)].filter(Boolean).join(" / "),
        row.id ? buttons({[row.history.length || row.carry ? "History & review" : "Review"]: () => editDecision(data, row)}) :
          "Unmatched review request"], box);
  };
  filter.onchange();
}

function editDecision(data, row) {
  const form = $("decision-form");
  if (!form.hidden) {
    $("decision-error").textContent = "Finish or cancel the current review before selecting another finding.";
    form.scrollIntoView({block:"center"});
    return;
  }
  const ticket = qualityRequest, version = revision, name = val("quality-source");
  const active = () => ticket === qualityRequest && version === revision && page === "quality";
  const context = $("decision-context");
  context.append(element("h3", row.ip + " / " + findingTitle(row)),
    element("p", name + " / Host " + (row.host + 1) + " / Finding " + (row.index + 1) + " / " + decisionLabels[row.state]));
  for (const value of [row.reason, row.detection, ...(row.applicability_lines || []), row.recommendation]) {
    if (value) context.append(element("p", value));
  }
  context.append(qualityDetail(data.assets[row.host]));
  if (row.carry) {
    const {source, reasons} = row.carry;
    const prior = element("div", undefined, "prior-decision");
    prior.append(element("h3", inheritedLabel(row)),
      element("p", [source.snapshot, source.finished].join(" / ")),
      element("p", [decisionLabels[source.state], source.operator, source.recorded].join(" / ")),
      element("p", source.note));
    if (reasons.length) prior.append(element("strong", "Evidence requiring review", "attention"), qualityList(reasons));
    else prior.append(element("p", "No relevant change detected in retained assessments.", "hint"));
    context.append(prior);
  }
  if (row.history.length) {
    context.append(element("h3", "Decision history"), qualityList(row.history.map(entry =>
      [entry.recorded, entry.operator, decisionLabels[entry.state], entry.note].join(" / "))));
  }
  const state = $("decision-state"), note = $("decision-note");
  state.replaceChildren();
  option(state, "", "Select a disposition");
  const choices = ["confirmed", "not_applicable", "false_positive", "needs_evidence"];
  if ((row.history.length || row.carry) && !openDecision(row)) choices.push("reopened");
  for (const key of choices) option(state, key, decisionLabels[key]);
  form.hidden = false;
  state.focus();
  form.scrollIntoView({block:"center"});
  form.onsubmit = async event => {
    event.preventDefault();
    if (!active() || $("decision-save").disabled) return;
    const error = $("decision-error");
    if (!state.value || !note.value.trim()) {
      error.textContent = "Choose a disposition and enter the evidence or rationale.";
      return;
    }
    const payload = {id:row.id, state:state.value, note:note.value.trim(), revision:row.history.at(-1)?.revision || 0};
    if (row.carry) payload.basis = row.carry.token;
    $("decision-cancel").disabled = $("decision-save").disabled = state.disabled = note.disabled = true;
    error.textContent = "Saving decision...";
    let saved;
    try {
      saved = await api("/api/dashboard/quality/dispositions?name=" + encodeURIComponent(name),
        {method:"POST", body:JSON.stringify(payload)});
    } catch (err) {
      if (!active()) return;
      $("decision-cancel").disabled = $("decision-save").disabled = state.disabled = note.disabled = false;
      error.textContent = err.message;
      return;
    }
    if (!active()) return;
    delete row.carry;
    row.history.push(saved);
    row.state = saved.state;
    closeDecision();
    renderDecisions(data, val("decision-filter"), "Saved " + decisionLabels[row.state] + " for " + row.ip + ". ");
    $("decision-status").scrollIntoView({block:"center"});
  };
}

$("decision-cancel").onclick = closeDecision;
