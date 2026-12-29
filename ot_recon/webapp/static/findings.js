// Snapshot decisions use their own revision and carry basis. Registry work
// uses a separate observation and journal revision, even for the same row.
let findingRequest = 0;
const findingFilters = new Map();
let requestedAsset;

function showAssetFindings(site, id) {
  requestedAsset = {site, id};
  navigate("findings");
}
const workLabels = {observed:"Observed", reviewed:"Reviewed", planned:"Planned",
  controlled:"Compensating control", pending:"Awaiting verification", verified:"Verified",
  reopened:"Reopened", accepted:"Accept risk"};
const acceptanceLabels = {active:"Accepted", expired:"Expired", review_required:"Review acceptance", none:"None"};
const findingOwner = row => row.work?.owner || row.acceptance?.owner || "Unassigned";
const findingReview = row => decisionLabels[row.technical?.state] || "Unavailable";
const findingSeverity = row => String(row.detail.severity || "Unrated");
const findingName = row => String(row.detail.finding || row.detail.rule_id || row.detail.cve || "Unnamed finding");
const findingAsset = row => row.asset || row.ip || "Unknown";

function resetFindings() {
  findingRequest++;
  $("finding-panel").hidden = true;
  $("finding-edit").onsubmit = null;
  $("finding-reconcile").hidden = true;
  for (const id of ["cards", "results", "filters", "context"]) $("finding-" + id).replaceChildren();
}

async function loadFindings(message = "") {
  resetFindings();
  if (!message) findingFilters.clear();
  const ticket = findingRequest, site = requestedAsset?.site || val("finding-site"), name = val("finding-source");
  if (requestedAsset) {
    findingFilters.set("Asset", requestedAsset.id);
    requestedAsset = null;
  }
  const active = () => ticket === findingRequest && page === "findings";
  const status = $("finding-status");
  status.textContent = "Loading findings…";
  $("finding-source-row").hidden = Boolean(site);
  $("finding-hint").textContent = site
    ? "Each linked finding shows its last recorded evidence. Absence alone cannot verify remediation. Technical reviews and time-limited acceptance leave severity unchanged."
    : "Review individual occurrences here. Select a reconciled site to assign owners, track deadlines and verify remediation.";
  let registryWarning = "";
  try {
    const result = await api("/api/registry");
    if (!active()) return;
    const select = $("finding-site");
    select.replaceChildren();
    option(select, "", "Saved snapshot");
    for (const entry of result.sites) option(select, entry.site, "Site / " + entry.site);
    if (site && !result.sites.some(s => s.site === site)) {
      $("finding-source-row").hidden = false;
      status.textContent = "Site unavailable. Select another review scope.";
      return;
    }
    select.value = site;
  } catch (err) {
    registryWarning = "Registry unavailable. " + err.message;
  }
  if (!active()) return;
  if (!site && !name) {
    status.textContent = registryWarning || "No local snapshot selected. Choose a registered site if available.";
    return;
  }
  try {
    const query = site ? "site=" + encodeURIComponent(site) : "name=" + encodeURIComponent(name);
    const data = await api("/api/dashboard/findings?" + query);
    if (!active()) return;
    const source = catalog.snapshots.find(s => s.name === name);
    $("finding-reconcile").hidden = Boolean(site) || !source;
    $("finding-reconcile").onclick = () => {
      if (active() && source) prepare("assets", {"asset-action":"reconcile", snapshot:source.path, keep:""});
    };
    status.textContent = [message, registryWarning, ...data.warnings].filter(Boolean).join(" ");
    paintFindings(data.rows, site);
  } catch (err) {
    if (active()) status.textContent = err.message;
  }
}

function paintFindings(rows, site) {
  const total = predicate => rows.filter(predicate).length;
  const cards = [["Findings", rows.length], ["Confirmed", total(r => r.technical?.state === "confirmed")],
    ["Reopened", total(r => r.technical?.state === "reopened" || r.work_state === "reopened")],
    ...(site ? [["Overdue", total(r => r.overdue)], ["Expired acceptances", total(r => r.acceptance_state === "expired")]]
             : [["Open reviews", total(r => r.technical && openDecision(r.technical))]])];
  for (const [title, count] of cards) {
    const tile = element("div", title);
    tile.append(element("strong", String(count)));
    $("finding-cards").append(tile);
  }
  const filters = [["Asset", findingAsset], ["Severity", findingSeverity], ["Verification", findingReview],
    ["Evidence", r => r.completeness]];
  if (rows.some(r => r.detail?.cve)) {
    filters.push(["Applicability evidence", r => r.applicability_confidence || (r.detail?.cve ? "unrecorded" : "Not applicable")],
      ["Advisory metadata", r => r.advisory_quality || "Unrecorded"]);
  }
  if (site) filters.push(["Remediation", r => workLabels[r.work_state]], ["Acceptance", r => acceptanceLabels[r.acceptance_state]],
    ["Owner", findingOwner], ["Deadline", r => r.overdue ? "Overdue" : r.work?.due ? "Scheduled" : "No deadline"],
    ["Observation", r => r.present ? "Present" : "Previously observed"]);
  const choices = filters.map(([label, get]) => {
    const control = element("select"), field = element("label", label);
    option(control, "", "All");
    const available = new Set(rows.map(get));
    for (const key of [...available].sort()) option(control, key, key);
    if (label === "Asset" && findingFilters.has(label) && !available.has(findingFilters.get(label)))
      option(control, findingFilters.get(label), findingFilters.get(label));
    if (findingFilters.has(label) && (label === "Asset" || available.has(findingFilters.get(label))))
      control.value = findingFilters.get(label);
    control.onchange = () => { findingFilters.set(label, control.value); paint(); };
    field.append(control);
    $("finding-filters").append(field);
    return [control, get];
  });
  function paint() {
    const box = $("finding-results");
    box.replaceChildren();
    const order = ["Critical", "High", "Medium", "Low", "Info"];
    const priority = r => (order.indexOf(findingSeverity(r)) + 1 || 6);
    const filtered = rows.filter(r => choices.every(([control, get]) => !control.value || control.value === get(r)))
      .sort((a, b) => priority(a) - priority(b));
    table("Findings", ["Finding / asset", "Severity", "Technical review", "Evidence",
      ...(site ? ["Remediation", "Risk acceptance", "Owner / deadline"] : []), "Actions"], filtered, row => {
      const identity = element("div");
      identity.append(element("strong", findingName(row)), element("p",
        [row.asset, row.ip, row.retired && "Retired", site && !row.present && "Previously observed",
          row.occurrences > 1 && "Ambiguous group"].filter(Boolean).join(" · "), "hint"));
      const actions = {Details: () => openFinding(row, "details")};
      if (row.technical) actions.Review = () => openFinding(row, "technical");
      if (site && row.occurrences === 1) actions.Manage = () => openFinding(row, "work");
      const owner = element("div", findingOwner(row));
      if (row.acceptance) owner.append(element("p", "Acceptance · " + row.acceptance.owner +
        " · " + row.acceptance.until, "hint"));
      if (row.work?.due) owner.append(element("p", (row.overdue ? "Overdue · " : "") + row.work.due,
        row.overdue ? "attention" : "hint"));
      return [identity, findingSeverity(row), findingReview(row), row.completeness,
        ...(site ? [workLabels[row.work_state], acceptanceLabels[row.acceptance_state], owner] : []), buttons(actions)];
    }, box);
  }
  paint();
}

function openFinding(row, mode) {
  const panel = $("finding-panel"), form = $("finding-edit"), context = $("finding-context");
  const work = mode === "work", technical = row.technical;
  if (!panel.hidden && !form.hidden && ($("finding-save").disabled || val("finding-note"))) {
    $("finding-error").textContent = "Save or close the current decision before opening another.";
    panel.scrollIntoView({block:"start"});
    return;
  }
  panel.hidden = false;
  $("finding-title").textContent = findingAsset(row) + " / " + findingName(row);
  context.replaceChildren();
  context.append(element("p", [row.snapshot, row.ip, findingSeverity(row), findingReview(row)].join(" · ")),
    element("p", row.detail.recommendation || "No recommendation recorded."),
    details("Finding evidence", row.detail));
  if (row.applicability_lines?.length) {
    const section = element("section");
    section.append(element("h3", "CVE applicability"));
    for (const line of row.applicability_lines) section.append(element("p", line));
    context.append(section);
  }
  if (row.advisory_lines?.length) {
    const sources = element("section");
    sources.append(element("h3", "Advisory evidence"));
    for (const line of row.advisory_lines) sources.append(element("p", line));
    context.append(sources);
  }
  if (technical) context.append(details("Technical decisions and inherited evidence", technical));
  if (row.asset) {
    context.append(element("p", "Last observed #" + row.last_observed + " · Current observation #" + row.observation +
      (row.verification_supported ? " · Comparable evidence available for verification." : " · Verified closure unavailable.")),
      details("Remediation and acceptance history", row.history));
    if (row.acceptance) context.append(element("p", [acceptanceLabels[row.acceptance_state],
      row.acceptance.owner, row.acceptance.until].join(" · ")));
  }
  form.hidden = mode === "details";
  panel.scrollIntoView({block:"start"});
  if (form.hidden) return;
  const choice = $("finding-choice"), date = $("finding-date"), error = $("finding-error");
  choice.replaceChildren();
  option(choice, "", "Choose a decision");
  const states = work ? ["reviewed","planned","controlled","pending","accepted","reopened"] :
    ["confirmed","not_applicable","false_positive","needs_evidence"];
  if (work && row.verification_supported) states.push("verified");
  if (!work && (technical.history.length || technical.carry) && !openDecision(technical)) states.push("reopened");
  for (const state of states) option(choice, state, (work ? workLabels : decisionLabels)[state]);
  $("finding-action").textContent = work ? "Remediation or risk acceptance" : "Technical decision";
  $("finding-owner-row").hidden = !work;
  $("finding-owner").required = work;
  $("finding-owner").value = row.work?.owner || row.acceptance?.owner || "";
  $("finding-note").value = error.textContent = "";
  choice.onchange = () => {
    const acceptance = work && choice.value === "accepted";
    const scheduled = work && ["planned","controlled","pending"].includes(choice.value);
    $("finding-date-row").hidden = !acceptance && !scheduled;
    $("finding-date-label").textContent = acceptance ? "Acceptance expiry with offset" : "Optional deadline with offset";
    date.required = acceptance;
    date.value = scheduled ? row.work?.due || "" : "";
  };
  choice.onchange();
  const ticket = findingRequest;
  form.onsubmit = async event => {
    event.preventDefault();
    if ($("finding-save").disabled || ticket !== findingRequest) return;
    const state = choice.value, note = val("finding-note");
    const payload = work ? {site:row.site, id:row.asset, observation:row.observation, finding:row.finding,
      revision:row.revision, owner:val("finding-owner"), state, note,
      until:state === "accepted" ? val("finding-date") : null, due:state === "accepted" ? null : val("finding-date") || null}
      : {id:technical.id, revision:technical.history.at(-1)?.revision || 0, basis:technical.carry?.token, state, note};
    const url = work ? "/api/dashboard/findings/remediation" :
      "/api/dashboard/quality/dispositions?name=" + encodeURIComponent(row.snapshot);
    $("finding-close").disabled = $("finding-save").disabled = true;
    error.textContent = "Saving…";
    try {
      await api(url, {method:"POST", body:JSON.stringify(payload)});
      if (ticket === findingRequest && page === "findings") await loadFindings("Decision saved.");
    } catch (err) {
      if (ticket === findingRequest) error.textContent = err.message;
    } finally {
      $("finding-close").disabled = $("finding-save").disabled = false;
    }
  };
}

$("finding-close").onclick = () => { $("finding-panel").hidden = true; $("finding-edit").onsubmit = null; };
$("finding-site").onchange = $("finding-source").onchange = () => loadFindings();
