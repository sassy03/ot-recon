// Render local job data as text. Device strings and operator notes are untrusted.
function element(tag, text, className) {
  const item = document.createElement(tag);
  if (text !== undefined) item.textContent = String(text);
  if (className) item.className = className;
  return item;
}

function prepare(command, args = {}) {
  $("command").value = command;
  $("note").value = "";
  $("capture").value = "";
  $("out").value = "";
  for (const [name, value] of Object.entries(args)) {
    if (name !== "format") $(name).value = String(value ?? "");
  }
  syncForm();
  // Switching workflows rebuilds the shared format options.
  if (args.format) {
    $("format").value = args.format;
    updateRunReview();
  }
  if (typeof navigate === "function") navigate("workflows");
  $("job-form").scrollIntoView({block: "center"});
  $("start").focus();
}

$("fleet").onclick = () => prepare("assets", {"asset-action": "fleet"});
$("inventory").onclick = () => prepare("assets", {"asset-action": "list"});
$("queue").onclick = () => prepare("assets", {"asset-action": "conflicts"});
$("archive").onclick = () => prepare("history", {"history-action": "list"});
$("approvals").onclick = () => prepare("review", {action: "list"});
$("verify").onclick = () => prepare("evidence", {"evidence-action": "verify"});

function snapshotActions(path) {
  return buttons({
    "Export topology": () => prepare("history", {"history-action":"topology", "topology-file":path, "migration-out":""}),
    Communications: () => prepare("history", {"history-action":"communications", communications:path}),
    Report: () => {
      $("nodiff").checked = false;
      prepare("report", {snapshot: path, baseline: ""});
    },
    Reconcile: () => prepare("assets", {"asset-action": "reconcile", snapshot: path}),
    Package: () => prepare("evidence", {"evidence-action": "pack", snapshot: path})
  });
}

function buttons(actions) {
  const box = element("div", undefined, "actions");
  for (const [title, handler] of Object.entries(actions)) {
    const button = element("button", title);
    button.type = "button";
    button.onclick = handler;
    box.append(button);
  }
  return box;
}

function details(label, value) {
  const panel = element("details");
  panel.append(element("summary", label), element("pre", JSON.stringify(value, null, 2)));
  return panel;
}

let pageSize = 50;

function table(title, columns, rows, cells, container = $("workspace")) {
  const heading = element("h3", title + " (" + rows.length + ")");
  const label = element("label", "Filter " + title.toLowerCase());
  const input = element("input");
  label.append(input);
  const scroll = element("div", undefined, "scroll");
  const grid = element("table");
  const head = grid.createTHead().insertRow();
  for (const column of columns) head.append(element("th", column));
  const body = grid.createTBody();
  const more = element("button", "Show more");
  let limit = pageSize;
  function paint() {
    body.replaceChildren();
    const query = input.value.trim().toLowerCase();
    const matching = query ? rows.filter(row => JSON.stringify(row).toLowerCase().includes(query)) : rows;
    heading.textContent = title + " (" + matching.length + " / " + rows.length + ")";
    for (const row of matching.slice(0, limit)) {
      const tr = body.insertRow();
      for (const value of cells(row)) tr.insertCell().append(value ?? "-");
    }
    more.hidden = limit >= matching.length;
  }
  input.oninput = () => { limit = pageSize; paint(); };
  more.onclick = () => { limit += pageSize; paint(); };
  paint();
  scroll.append(grid);
  container.append(heading, label, scroll, more);
}

function componentTable(hosts, container = $("workspace")) {
  const rows = [];
  for (const host of hosts) {
    const inventory = host.component_inventory;
    if (!inventory || inventory.version !== 1 || !Array.isArray(inventory.items)) continue;
    const subject = host.observation ? host.ip + " / #" + host.observation : host.ip;
    if (inventory.truncated) container.append(element("p", subject + " / Component evidence truncated.", "hint"));
    if (inventory.unresolved?.length) {
      container.append(element("p", subject + " / Unresolved: " + inventory.unresolved.join(", "), "hint"));
    }
    for (const item of inventory.items) rows.push({subject, ...item});
  }
  if (rows.length) table("Component inventory", ["Address / observation","Kind","Component","Reported values",
    "Disputed fields","Evidence"], rows, row => [row.subject, row.kind, row.id,
    Object.entries(row.fields).map(([k,v]) => k + ": " + v).join(" / ") || "-",
    Object.keys(row.conflicts).join(", ") || "-", details("Sources", row)], container);
  return rows.length;
}

function compareRows(rows, container = $("workspace")) {
  if (rows.length < 2) return;
  const box = element("div", undefined, "comparison");
  for (const [label, index] of [["Earlier", 0], ["Later", rows.length - 1]]) {
    const panel = element("label", label + " observation");
    const picker = element("select");
    const view = element("pre");
    rows.forEach(row => picker.append(element("option", "#" + row.observation + " / " + row.source)));
    picker.selectedIndex = index;
    const refresh = () => {
      const row = rows[picker.selectedIndex];
      view.textContent = JSON.stringify({ip: row.ip, score: row.score, score_model: row.score_model, ...row.evidence}, null, 2);
    };
    picker.onchange = refresh;
    refresh();
    panel.append(picker, view);
    box.append(panel);
  }
  container.append(element("h3", "Compare observations"), box);
}

function communicationTable(data, box) {
  if (!data) {
    box.append(element("p", "Directional communication evidence unavailable in this snapshot.", "hint"));
    return;
  }
  box.append(element("p", data.packets + " selected packets across all severities. Destination ports alone " +
    "do not confirm protocols or established sessions. Section and interface numbers are capture-local.", "hint"));
  table("Recorded communications", ["Source", "Destination", "Service port", "Section / interface",
    "Packets", "Timed", "First seen (UTC)", "Last seen (UTC)"], data.flows, r => [
    r.src, r.dst, r.port + "/" + r.transport, r.section == null ? "Unknown" : r.section + " / " + r.interface,
    r.packets, r.timed_packets, r.first_seen, r.last_seen
  ], box);
}

function renderWorkspace(command, data, artifacts = []) {
  const box = $("workspace");
  box.replaceChildren();
  $("logs").open = false;
  $("result-heading").textContent = [command, data?.site, data?.id].filter(Boolean).join(" / ");
  $("download").hidden = false;
  $("download").onclick = () => {
    const link = element("a");
    link.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], {type: "application/json"}));
    link.download = "ot-recon-" + command + ".json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
  if (artifacts.length) {
    const files = element("ul", undefined, "files");
    for (const file of artifacts) {
      const item = element("li");
      item.append(element("strong", file.kind), element("code", file.path));
      if (file.kind === "snapshot") item.append(snapshotActions(file.path));
      files.append(item);
    }
    box.append(element("h3", "Local files"), files);
  }
  if (!data) return;
  if (command === "storage") {
    box.append(element("h3", data.verified ? "Restore verified" : "Assessment storage"),
      element("code", data.root), element("p", data.free_bytes.toLocaleString() + " bytes free"));
    if (data.sessions) table("Interrupted sessions", ["Session", "Staged files", "Check report pair", "Cleanup"], data.sessions,
      r => [r.session, r.staged_files, r.check_reports.join(", "), r.cleaned ? "Cleaned" : "Pending"]);
    const ids = data.backups || [data.backup_id];
    table("Database backups", ["Backup ID", "Action"], ids, id => [id, buttons({
      Verify: () => prepare("storage", {operation: "verify", "backup-id": id})
    })]);
    box.append(details("Database inventory", data.databases));
    return;
  }
  if (data.plan) box.append(element("h3", "Dry run / no scan executed"), element("pre", data.plan));
  if (Array.isArray(data.hosts)) {
    table("Host inventory", ["Address", "Type", "Vendor", "Model", "Firmware", "Priority", "Evidence"],
      data.hosts, h => [h.ip, h.type, h.vendor, h.model, h.firmware,
        [h.risk_severity, h.risk_score].filter(v => v != null).join(" / ") || "-",
        details("Inspect", h)]);
  }
  if (command === "history" && Array.isArray(data.frames)) {
    const playback = element("div");
    box.append(playback);
    renderPlayback(playback, data);
  }
  if (command === "history" && "communications" in data) communicationTable(data.communications, box);
  if (data.scan?.mode === "passive") communicationTable(data.scan.passive?.communications, box);
  const asset = (action, id, extra = {}) => prepare("assets", {
    site: data.site, "asset-action": action, "asset-id": id, ...extra
  });
  if (Array.isArray(data.sites)) table("Sites", ["Site", "Runs", "Active", "Retired", "Pending", "Actions"], data.sites,
    r => [r.site, r.runs, r.active, r.retired, r.pending, buttons({
      Assets: () => asset("list", "", {site: r.site}), Archive: () => asset("runs", "", {site: r.site}),
      Baselines: () => asset("baselines", "", {site: r.site})
    })]);
  if (Array.isArray(data.runs)) table("Site archive", ["Run", "Time", "Source", "Storage", "Actions"], data.runs,
    r => [r.run, r.stamp, r.source, r.compressed == null ? "Replay required" : r.compressed ? "Compressed" : "Raw",
      buttons({Approve: () => asset("approve", "", {run: r.run, name: ""}),
        Compare: () => asset("compare", "", {run: r.run, name: ""})})]);
  if (Array.isArray(data.assets)) table("Assets", ["ID", "Status", "Address", "Observations", "Investigate"], data.assets,
    r => [r.id, r.status, r.latest_ip, r.observations, buttons({
      Timeline: () => asset("timeline", r.id), Risks: () => asset("risks", r.id),
      Criticality: () => asset("criticality", r.id)
    })]);
  if (Array.isArray(data.pending) || Array.isArray(data.observations)) {
    table("Identity evidence", ["Observation", "Address", "Asset", "Reason", "Evidence", "Review"],
      data.pending || data.observations, r => [r.observation, r.ip, r.asset, r.reason,
        details("Sources", r), r.asset ? buttons({Timeline: () => asset("timeline", r.asset)}) :
          buttons({Associate: () => asset("confirm", "", {observation: r.observation}),
            Separate: () => asset("separate", "", {observation: r.observation})})]);
  }
  if (Array.isArray(data.timeline)) {
    componentTable(data.timeline.map(r => ({...r.evidence, ip:r.ip, observation:r.observation})));
    compareRows(data.timeline);
    table("Lifecycle", ["Observation", "Address", "Score", "Model", "Transitions", "Source"], data.timeline,
      r => [r.observation, r.ip, r.score, r.score_model || "unversioned", r.events.map(e => [e.kind, e.component, e.field].filter(Boolean).join(" ")).join(", "),
        details(r.source, r)]);
    table("Decision journal", ["When", "Operator", "Action", "Details"], data.journal,
      r => [r.recorded, r.operator, r.kind, details("Record", r)]);
  }
  if (Array.isArray(data.findings) && command === "assets") {
    box.append(element("p", "Operational criticality / " + (data.criticality || "Unassigned")),
      details("Score and coverage", {score: data.score, coverage: data.coverage}));
    table("Risk register", ["Finding", "Severity", "State", "Evidence", "Action"], data.findings,
      r => [r.detail.finding, r.detail.severity, r.state, details("Review", r),
        buttons({Decide: () => asset("disposition", data.id, {observation: data.observation,
          state: "reviewed", finding: r.finding, owner: r.decision?.owner || "", until: ""})})]);
  }
  if (Array.isArray(data.snapshots)) table("Snapshots", ["Time", "Hosts", "High or critical", "Communication rows", "Actions"], data.snapshots,
    r => [r.timestamp, r.hosts, r.high_severity, r.communication_count ?? "Unavailable", snapshotActions(r.path)]);
  if (data.errors?.length) box.append(details("Errors (" + data.errors.length + ")", data.errors));
  if (Array.isArray(data.baselines)) table("Baselines", ["Name", "Status", "Actions"], data.baselines,
    r => [r.name, r.revoked ? "Revoked" : "Approved", command === "assets" ? buttons({
      Compare: () => asset("compare", "", {name:r.name, run:""}),
      Revoke: () => asset("revoke", "", {name:r.name})
    }) : buttons({
      History: () => prepare("review", {action: "show", name: r.name}),
      Compare: () => prepare("drift", {baseline: "approved:" + r.name, latest: ""})
    })]);
  if (command === "diff") {
    box.append(element("p", data.baseline_timestamp + " to " + data.latest_timestamp));
    for (const limit of data.limitations || []) box.append(element("p", limit));
    const changes = [];
    for (const [label, ips] of [["New", data.new_hosts], ["Removed", data.removed_hosts],
                               ["Unobserved", data.unobserved_hosts]]) {
      for (const ip of ips || []) changes.push({ip, label});
    }
    for (const [ip, change] of Object.entries(data.host_changes || {})) {
      changes.push({ip, label: "Changed", change});
    }
    table("Snapshot differences", ["Address", "Observation", "Details"], changes,
      r => [r.ip, r.label, r.change ? details("Compare", r.change) : "-"]);
  }
  const events = data.drift?.events || data.reviewed_drift?.events || data.scan?.change_review?.events;
  if (events) table("Changes", ["Address", "Severity", "Change", "Maintenance", "Evidence"], events,
    r => [r.ip, r.severity, r.summary, r.maintenance, details("Review", r)]);
  const hosts = Array.isArray(data.hosts) ? data.hosts : data.protocol_hosts || [];
  componentTable(data.component_hosts || hosts);
  const protocols = hosts.flatMap(host => Object.entries(host.protocol_evidence || {})
    .map(([protocol, entry]) => ({ip: host.ip, protocol, ...entry})));
  if (protocols.length) {
    table("Protocol identity evidence", ["Address", "Protocol", "Outcomes", "Observations"], protocols,
      r => [r.ip, r.protocol, Object.entries(r.counts).filter(([, n]) => n)
        .map(([label, n]) => label + " " + n).join(", "),
        r.observations.length ? details("Fields and sources", r.observations) : "No usable identity"]);
  }
  if (data.iec62443) {
    const alignment = data.iec62443;
    box.append(element("p", "Review guidance only. No conformity or security level determination."));
    for (const limit of alignment.limitations) box.append(element("p", limit));
    table("IEC 62443 evidence and control alignment",
      ["Topic", "Evidence status", "Observations", "Manual verification"], alignment.requirements,
      r => [r.id + " / " + r.name, r.status,
        r.evidence.length ? details("Sources (" + r.evidence.length + ")", r.evidence) : "No recorded evidence",
        r.recommendation]);
  }
  const policy = data.assurance || data.scan?.assurance || data.drift?.assurance;
  if (policy) box.append(details("Segmentation assurance", policy));
  $("raw").open = !box.childElementCount;
  if (!$("workflows").hidden) $("result-heading").focus();
}
