// Registry browsing never submits jobs. Decisions use the existing reviewed forms.
let registryTicket = 0;
let registryData;
const sitePicker = $("registry-site");
const viewPicker = $("registry-view");
const registryStatus = $("registry-status");
const registryList = $("registry-list");
const registryDetail = $("registry-detail");

function resetRegistry() {
  ++registryTicket;
  registryData = null;
  registryList.replaceChildren();
  registryDetail.replaceChildren();
  sitePicker.disabled = viewPicker.disabled = true;
  registryStatus.textContent = "";
}

function showExplorer(persistent) {
  $("persistent-assets").hidden = !persistent;
  $("snapshot-assets").hidden = persistent;
  $("show-snapshot").setAttribute("aria-pressed", String(!persistent));
  $("show-registry").setAttribute("aria-pressed", String(persistent));
  resetRegistry();
  if (!persistent) return loadInventory();
  return loadSites();
}

async function loadSites() {
  const ticket = ++registryTicket;
  registryStatus.textContent = "Reading registry sites...";
  try {
    const {sites} = await api("/api/registry");
    if (ticket !== registryTicket) return;
    const previous = sitePicker.value;
    sitePicker.replaceChildren();
    for (const row of sites) option(sitePicker, row.site, row.site + " / " + row.runs + " runs");
    if (!sites.length) {
      registryStatus.textContent = "No sites yet. Choose a saved snapshot and prepare reconciliation.";
      return;
    }
    if (sites.some(r => r.site === previous)) sitePicker.value = previous;
    return loadRegistry();
  } catch (err) {
    if (ticket === registryTicket) registryStatus.textContent = err.message;
  }
}

async function loadRegistry() {
  resetRegistry();
  const ticket = registryTicket;
  sitePicker.disabled = false;
  registryStatus.textContent = "Reading persistent assets...";
  try {
    const data = await api("/api/registry?site=" + encodeURIComponent(sitePicker.value));
    if (ticket !== registryTicket) return;
    registryData = data;
    viewPicker.disabled = false;
    paintRegistry();
  } catch (err) {
    if (ticket === registryTicket) registryStatus.textContent = err.message;
  }
}

function registryJob(site, action, id = "", fields = {}) {
  prepare("assets", {site, "asset-action":action, "asset-id":id, observation:"", ...fields});
}

function paintRegistry() {
  if (!registryData) return;
  ++registryTicket;
  const {site, assets, pending, conflicts} = registryData;
  const view = viewPicker.value || "all";
  registryStatus.textContent = assets.length + " assets / " + pending.length +
    " unresolved observations / " + conflicts.length + " observations with conflict history";
  registryList.replaceChildren();
  registryDetail.replaceChildren();
  if (view === "pending" || view === "conflicts") {
    const open = view === "pending";
    registryList.append(element("p", open ? "Review evidence before associating an observation." :
      "Original identity disputes remain visible after linking. Only unresolved rows need a decision.", "hint"));
    table(open ? "Unresolved observations" : "Identity conflicts",
      ["Observation", "Address", "Original reason", "Link", "Evidence", "Action"], open ? pending : conflicts,
      row => [row.observation, row.ip, row.reason, row.asset || "Unresolved", details("Sources", row),
        row.asset ? buttons({Inspect: () => inspectAsset(site, row.asset)}) :
          buttons({Review: () => reviewObservation(row)})], registryList);
  } else {
    table("Assets", ["Asset", "Status", "Address", "Vendor / model", "Serial", "Firmware", "Protocols", "Observations", ""],
      assets.filter(row => view === "all" || row.status === view),
      row => [row.id, row.status, row.latest_ip, [row.vendor,row.model].filter(Boolean).join(" / "),
        row.serial_number, row.firmware, row.protocols.join(", "), row.observations,
        buttons({Inspect: () => inspectAsset(site, row.id)})], registryList);
  }
}

function reviewObservation(row) {
  ++registryTicket;
  const {site, assets} = registryData;
  const observation = row.observation;
  const label = element("label", "Associate with an existing asset");
  const picker = element("select");
  option(picker, "", "Select an asset");
  for (const asset of assets) {
    const candidate = row.candidates.includes(asset.id);
    option(picker, asset.id, [candidate ? "Candidate" : "", asset.id, asset.latest_ip, asset.model,
      asset.serial_number, asset.status].filter(Boolean).join(" / "));
  }
  label.append(picker);
  const actions = buttons({
    Associate: () => {
      if (picker.value) registryJob(site, "confirm", picker.value, {observation});
    },
    "Create separate asset": () => registryJob(site, "separate", "", {observation})
  });
  const associate = actions.querySelectorAll("button")[0];
  associate.disabled = true;
  picker.onchange = () => { associate.disabled = !picker.value; };
  registryDetail.replaceChildren(element("h3", "Observation #" + observation + " / " + row.ip),
    details("Identity evidence and candidates", row), label, actions);
  registryDetail.focus();
}

async function inspectAsset(site, id) {
  const ticket = ++registryTicket;
  registryDetail.replaceChildren(element("p", "Reading " + id + "..."));
  registryDetail.focus();
  try {
    const data = await api("/api/registry?site=" + encodeURIComponent(site) + "&id=" + encodeURIComponent(id));
    if (ticket === registryTicket) paintAsset(data);
  } catch (err) {
    if (ticket === registryTicket) registryDetail.replaceChildren(element("p", err.message));
  }
}

$("show-snapshot").onclick = () => showExplorer(false);
$("show-registry").onclick = () => showExplorer(true);
$("registry").onclick = () => registryJob(sitePicker.value || "default", "list");
sitePicker.onchange = loadRegistry;
viewPicker.onchange = paintRegistry;

function paintAsset({site, id, status, latest, timeline, journal, register}) {
  const job = (action, fields) => registryJob(site, action, id, fields);
  const shortcuts = {"Export timeline": () => job("timeline", {out:""})};
  if (latest) shortcuts.Criticality = () => job("criticality", {level:register?.criticality || "low"});
  if (status === "active") shortcuts.Retire = () => job("retire");
  const panel = element("div");
  const evidence = latest?.evidence || {};
  const views = {
    Identity() {
      if (!latest) return panel.append(element("p", "No linked observations. See Operator decisions for prior links."));
      panel.append(element("p", "Latest linked observation #" + latest.observation + " / " + latest.ip +
        " / " + (latest.stamp || "Time unavailable")));
      const fields = ["vendor","model","serial_number","firmware","mac","device_type","component_name","mlfb"];
      table("Latest identity", ["Attribute", "Observed value", "Conflicting values"], fields,
        field => [field, evidence[field], evidence.identity_conflicts?.[field] ?
          details("Disputed", evidence.identity_conflicts[field]) : null], panel);
      panel.append(details("Source observation", latest));
    },
    "Components"() {
      const rows = timeline.map(r => ({...r.evidence, ip:r.ip, observation:r.observation}));
      if (!componentTable(rows, panel)) panel.append(element("p", "No component records retained."));
    },
    "Observed protocols"() {
      const protocols = timeline.flatMap(row => Object.entries(row.evidence.protocol_evidence || {})
        .map(([protocol, entry]) => ({observation:row.observation, ip:row.ip, protocol, entry})));
      table("Protocol evidence", ["Observation", "Address", "Protocol", "Evidence"], protocols,
        row => [row.observation, row.ip, row.protocol, details("Outcomes and observations", row.entry)], panel);
      if (!protocols.length) panel.append(element("p", "No protocol evidence retained for these observations."));
    },
    "Firmware history"() {
      table("Firmware in import order", ["Observation", "Time", "Firmware", "Transition", "Evidence"], timeline,
        row => [row.observation, row.stamp, row.evidence.firmware,
          row.evidence.identity_conflicts?.firmware ? "Disputed" :
            row.events.find(e => e.field === "firmware")?.kind,
          details("Sources", row.evidence.identity_evidence?.firmware || [])], panel);
    },
    "Evidence provenance"() {
      table("Source records", ["Observation", "Source", "Mode", "Match reason", "Record"], timeline,
        row => [row.observation, row.source, row.mode, row.reason, details("Digest and evidence", row)], panel);
      compareRows(timeline, panel);
    },
    "Risk register"() {
      if (!register || !latest) return panel.append(element("p", "Risk register unavailable for this asset."));
      panel.append(element("p", "Criticality / " + (register.criticality || "Unassigned")),
        details("Latest score and coverage", {score:register.score, coverage:register.coverage}));
      table("Recorded findings", ["Finding", "Severity", "State", "Last observed", "Evidence", "Action"],
        register.findings, row => [row.detail.finding, row.detail.severity, row.state, row.last_observed,
          details("Decision and evidence", row), buttons({Decide: () => job("disposition", {
            observation:register.observation, finding:row.finding, state:"reviewed",
            owner:row.decision?.owner || "", until:""
          })})], panel);
      panel.append(element("p", "Missing findings alone do not establish remediation.", "hint"));
    },
    "Lifecycle timeline"() {
      table("Linked observations", ["Observation", "Time", "Address", "Score / model", "Events", "Action"],
        timeline, row => [row.observation, row.stamp, row.ip,
          row.score == null ? null : row.score + " / " + (row.score_model || "unversioned"),
          details(row.events.map(e => [e.kind, e.component, e.field].filter(Boolean).join(" ")).join(", "), row.events),
          buttons({Unlink: () => job("unlink", {observation:row.observation})})], panel);
    },
    "Operator decisions"() {
      table("Asset journal", ["Time", "Operator", "Action", "Observation", "Record"], journal,
        row => [row.recorded, row.operator, row.kind, row.observation, details("Details", row.detail)], panel);
    }
  };
  const navigation = buttons(Object.fromEntries(Object.entries(views).map(([name, render]) =>
    [name, () => {
      panel.replaceChildren();
      for (const button of navigation.querySelectorAll("button"))
        button.setAttribute("aria-pressed", String(button.textContent === name));
      render();
    }])));
  registryDetail.replaceChildren(element("h2", site + " / " + id + " / " + status),
    navigation, panel, element("h3", "Prepare workflow"), buttons(shortcuts));
  navigation.querySelectorAll("button")[0].onclick();
}
