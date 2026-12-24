// Independent request generations keep site decisions and baseline decisions separate.
let reviewRequest = 0;
let riskRequest = 0;
const gov = id => $("gov-" + id);

function resetGovernance() {
  reviewRequest++;
  riskRequest++;
  for (const id of ["actions","comparison","calendar","journal","risks","decisions","status","risk-status"])
    gov(id).replaceChildren();
  for (const id of ["baseline","snapshot","approve","site","owner","filter"]) gov(id).disabled = true;
}

function menu(select, rows, key, label, placeholder) {
  const previous = select.value;
  select.replaceChildren();
  if (placeholder) option(select, "", placeholder);
  for (const row of rows) option(select, row[key], label(row));
  if (rows.some(row => row[key] === previous)) select.value = previous;
  select.disabled = !rows.length;
}

async function loadGovernance(snapshots) {
  resetGovernance();
  const request = reviewRequest;
  const risks = riskRequest;
  const snapshot = gov("snapshot");
  menu(snapshot, snapshots, "name", row => row.name + " / " + source(row), "Choose a snapshot");
  const selected = () => snapshots.find(row => row.name === snapshot.value);
  const refresh = () => {
    gov("approve").disabled = !selected();
    return loadComparison(gov("baseline").value, selected());
  };
  gov("approve").onclick = () => {
    if (selected()) prepare("review", {action:"approve", name:"", snapshot:selected().path});
  };
  gov("status").textContent = "Reading approvals...";
  gov("risk-status").textContent = "Reading registry sites...";
  await Promise.all([
    api("/api/governance/reviews").then(({baselines}) => {
      if (request !== reviewRequest) return;
      menu(gov("baseline"), baselines, "name", r => r.name + (r.revoked ? " (revoked)" : ""));
      snapshot.onchange = gov("baseline").onchange = refresh;
      return refresh();
    }).catch(err => {
      if (request === reviewRequest) gov("status").textContent = err.message;
    }),
    api("/api/registry").then(({sites}) => {
      if (risks !== riskRequest) return;
      menu(gov("site"), sites, "site", r => r.site);
      gov("site").onchange = loadRemediation;
      return loadRemediation();
    }).catch(err => {
      if (risks === riskRequest) gov("risk-status").textContent = err.message;
    })
  ]);
}

async function loadComparison(name, snapshot) {
  const request = ++reviewRequest;
  for (const id of ["actions","comparison","calendar","journal"]) gov(id).replaceChildren();
  const status = gov("status");
  if (!name) {
    status.textContent = "No baselines yet. Choose a saved snapshot to prepare approval.";
    return;
  }
  status.textContent = "Reading approval history...";
  const url = "/api/governance/reviews?name=" + encodeURIComponent(name);
  const job = (action, fields = {}) => prepare("review", {action, name, ...fields});
  try {
    let state, warning;
    if (snapshot) {
      try {
        state = await api(url + "&snapshot=" + encodeURIComponent(snapshot.name));
      } catch (err) {
        if (request !== reviewRequest) return;
        warning = err.message;
      }
    }
    // Keep the calendar and history usable when a snapshot is missing or unreadable.
    if (!state) state = await api(url);
    if (request !== reviewRequest) return;
    const actions = gov("actions");
    actions.append(details("Approval / " + state.approval.source, state.approval));
    table("Baseline decision history", ["Time", "Operator", "Decision", "Note", "Record"],
      [...state.history].reverse(), r => [r.at, r.operator, r.action, r.note, details("Details", r)], gov("journal"));
    if (state.revoked) {
      status.textContent = "Revoked baseline. Review history only.";
      return;
    }
    actions.append(buttons({
      "Add window": () => job("window", {"window-start":"", "window-end":"", ip:"", kind:""}),
      Revoke: () => job("revoke")
    }));
    maintenanceCalendar(state.windows, job);
    if (!state.comparison) {
      status.textContent = warning || "Choose a saved snapshot to compare against " + name + ".";
      return;
    }
    const drift = state.comparison.reviewed_drift;
    status.textContent = drift.review.pending + " pending / " + drift.review.acknowledged +
      " acknowledged / highest severity " + (drift.worst || "none");
    paintChanges(state.comparison, snapshot, job);
  } catch (err) {
    if (request === reviewRequest) status.textContent = err.message;
  }
}

function paintChanges(diff, snapshot, job) {
  const box = gov("comparison");
  const drift = diff.reviewed_drift;
  for (const reason of drift.limitations || []) box.append(element("p", reason));
  if (drift.assurance) box.append(details("Policy comparison", drift.assurance));
  const label = element("label", "Change queue");
  const select = element("select");
  option(select, "pending", "Pending acknowledgement");
  option(select, "ack", "Acknowledged");
  option(select, "all", "All changes");
  label.append(select);
  const queue = element("div");
  box.append(label, queue);
  select.onchange = () => {
    queue.replaceChildren();
    const rows = drift.events.filter(r => select.value === "all" || Boolean(r.acknowledgement) === (select.value === "ack"));
    table("Change review", ["Severity","Address","Change","Maintenance","Evidence","Decision"], rows, r => {
      const decide = () => job(r.acknowledgement ? "reopen" : "ack", {snapshot:snapshot.path, event:r.event_id});
      return [r.severity, r.ip, r.summary, r.maintenance, details("Review", r),
        buttons(r.acknowledgement ? {Reopen:decide} : {Acknowledge:decide})];
    }, queue);
  };
  select.onchange();
  const rows = [];
  for (const ip of diff.new_hosts || []) rows.push([ip,"Host","Not observed","Observed"]);
  for (const ip of diff.removed_hosts || []) rows.push([ip,"Host","Observed","Removed from inventory"]);
  for (const ip of diff.unobserved_hosts || []) rows.push([ip,"Host","Observed","Unobserved"]);
  for (const [ip, change] of Object.entries(diff.host_changes || {})) {
    for (const [field, values] of Object.entries(change)) {
      if (field.endsWith("_change") && Array.isArray(values)) rows.push([ip,field,values[0],values[1]]);
      else if (field === "identity_conflict_changes") {
        for (const [key, delta] of Object.entries(values))
          rows.push([ip,key + " conflicts",delta.before,delta.after]);
      } else rows.push([ip,field,null,values]);
    }
  }
  const cell = value => value && typeof value === "object" ? details("Evidence", value) : value;
  table("Baseline comparison", ["Address", "Attribute", "Approved", "Snapshot / qualified delta"],
    rows, row => row.map(cell), box);
}

// Endpoints are canonical UTC. Avoid rounding sub-millisecond endpoints to midnight.
function windowOnDay(window, day) {
  const last = window.end.slice(0,10);
  const midnight = /^00:00:00(?:\.0+)?[+]00:00$/.test(window.end.slice(11));
  return window.start.slice(0,10) <= day && (last > day || (last === day && !midnight));
}

function maintenanceCalendar(windows, job) {
  const box = gov("calendar");
  const heading = element("h3", "Maintenance calendar / UTC");
  const grid = element("div", undefined, "maintenance-grid");
  const list = element("div");
  const now = new Date();
  let month = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1);
  const rows = [...windows].sort((a,b) => Date.parse(a.start) - Date.parse(b.start));
  function agenda(day) {
    list.replaceChildren();
    const matches = day ? rows.filter(w => windowOnDay(w, day)) : rows;
    table(day || "All uncancelled windows", ["Start", "End", "Address", "Kind", "Note", "Action"],
      matches, w => [w.start, w.end, w.ip || "All", w.kind || "All", w.note,
        buttons({Cancel: () => job("cancel", {"window-id":w.id})})], list);
  }
  function paint(offset) {
    const date = new Date(month);
    month = date.setUTCMonth(date.getUTCMonth() + offset);
    heading.textContent = "Maintenance calendar / " + date.toISOString().slice(0,7) + " UTC";
    grid.replaceChildren();
    for (const name of ["Mon","Tue","Wed","Thu","Fri","Sat","Sun"]) grid.append(element("strong", name));
    for (let i = 0; i < (date.getUTCDay()+6)%7; i++) grid.append(element("span"));
    const current = date.getUTCMonth();
    while (date.getUTCMonth() === current) {
      const day = date.toISOString().slice(0,10);
      const count = rows.filter(w => windowOnDay(w, day)).length;
      const button = element("button", date.getUTCDate() + (count ? " (" + count + ")" : ""));
      button.setAttribute("aria-label", day + " / " + count + " windows");
      if (count) button.className = "scheduled";
      button.onclick = () => agenda(day);
      grid.append(button);
      date.setUTCDate(date.getUTCDate()+1);
    }
    agenda();
  }
  box.replaceChildren(heading, buttons({Previous: () => paint(-1), Next: () => paint(1),
    "All windows": () => agenda()}), grid, list);
  paint(0);
}

async function loadRemediation() {
  const ticket = ++riskRequest;
  const site = gov("site").value;
  const status = gov("risk-status");
  const owner = gov("owner"), filter = gov("filter");
  const box = gov("risks");
  box.replaceChildren();
  gov("decisions").replaceChildren();
  owner.disabled = filter.disabled = true;
  owner.onchange = filter.onchange = null;
  if (!site) {
    status.textContent = "No registry sites. Reconcile a saved snapshot in Asset explorer.";
    return;
  }
  status.textContent = "Reading risk decisions...";
  try {
    const data = await api("/api/governance/remediation?site=" + encodeURIComponent(site));
    if (ticket !== riskRequest) return;
    const findings = data.findings;
    const owners = [...new Set(findings.map(r => r.owner).filter(Boolean))].sort();
    menu(owner, owners.map(name => ({name})), "name", r => r.name, "All owners");
    filter.disabled = false;
    const filters = {
      all: () => true, unowned: r => !r.owner, expiring: r => r.expiring,
      ready: r => r.verification_supported && r.state !== "verified"
    };
    function render() {
      box.replaceChildren();
      const owned = findings.filter(r => !owner.value || r.owner === owner.value);
      const count = test => owned.filter(test).length;
      status.textContent = count(filters.unowned) + " unassigned / " + count(filters.expiring) +
        " expiring by " + data.horizon + " / " + count(r => r.state === "expired") + " expired / " +
        count(filters.ready) + " ready for verification";
      if (data.unassessed.length) box.append(details("Missing current assessments", data.unassessed));
      const match = filters[filter.value || "all"] || (r => r.state === filter.value);
      table("Remediation queue", ["Asset", "Finding", "Severity", "Owner", "Disposition", "Expiry",
        "Evidence", "Prepare"], owned.filter(match), row => {
        const decide = state => registryJob(site, "disposition", row.asset, {
          observation:row.observation, finding:row.finding, owner:row.owner || "", state, until:""
        });
        const actions = {Assign: () => decide("planned"), Review: () => decide("reviewed"),
          Accept: () => decide("accepted")};
        if (filters.ready(row)) actions.Verify = () => decide("verified");
        return [row.asset + (row.retired ? " (retired)" : ""), row.detail.finding, row.detail.severity,
          row.owner || "Unassigned", row.state, row.until, details(row.verification_supported ?
            "Verification supported" : "Review evidence", row), buttons(actions)];
      }, box);
    }
    owner.onchange = filter.onchange = render;
    render();
    table("Site decision history", ["Time", "Asset", "Operator", "Action", "Owner", "Record"],
      data.journal, row => [row.recorded, row.asset, row.operator, row.kind, row.detail.owner,
        details("Details", row)], gov("decisions"));
  } catch (err) {
    if (ticket === riskRequest) status.textContent = err.message;
  }
}
