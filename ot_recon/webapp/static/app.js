const token = new URLSearchParams(location.search).get("token") || "";
const $ = (id) => document.getElementById(id);

const FORMATS = {
  scan: ["table", "json", "csv", "html", "all"],
  tags: ["table", "json", "csv", "all"],
  passive: ["table", "json", "csv", "html", "all"],
  drift: ["text", "json", "csv"],
};

const ROWS = {
  scan: ["managed-row", "config-row", "scope-row", "exclude-row", "custom-profile-row", "dry-run-row", "outfile-row", "no-history-row", "target-row", "format-row", "profile-row", "deep-row", "snmp-row", "nvd-row", "baseline-row"],
  tags: ["managed-row", "config-row", "scope-row", "outfile-row", "target-row", "format-row", "vendor-row", "values-row"],
  passive: ["managed-row", "config-row", "outfile-row", "no-history-row", "pcap-row", "format-row", "nvd-row", "baseline-row"],
  drift: ["baseline-row", "latest-row", "format-row"],
  diff: ["from-row", "to-row"],
  history: ["history-action-row", "limit-row", "migrate-row", "migration-out-row"],
  report: ["snapshot-row", "out-row", "nodiff-row", "baseline-row"],
  review: ["action-row", "name-row", "note-row", "event-row", "snapshot-row",
           "window-id-row", "window-start-row", "window-end-row", "ip-row", "kind-row"],
  evidence: ["evidence-action-row", "capture-row", "bundle-row", "sha256-row"],
  assets: ["asset-format-row", "mapping-row", "run-row", "keep-row", "level-row", "finding-row", "state-row", "owner-row", "until-row", "asset-action-row", "asset-id-row", "site-row", "observation-row", "snapshot-row", "note-row"],
  demo: ["out-row"],
};

const ALL_ROWS = [...new Set(Object.values(ROWS).flat())];

const REVIEW_FIELDS = {
  list: [],
  show: ["name"],
  approve: ["name", "snapshot", "note"],
  revoke: ["name", "note"],
  window: ["name", "window-start", "window-end", "ip", "kind", "note"],
  cancel: ["name", "window-id", "note"],
  ack: ["name", "snapshot", "event", "note"],
  reopen: ["name", "snapshot", "event", "note"],
};

const ASSET_FIELDS = {
  export: ["asset-format", "out"], fleet: [], runs: [], import: ["bundle", "sha256", "keep"], baselines: [],
  approve: ["name", "run", "note"], compare: ["name", "run"], revoke: ["name", "note"],
  risks: ["asset-id"], criticality: ["asset-id", "level", "note"],
  disposition: ["asset-id", "observation", "finding", "state", "owner", "note"],
  list: [], conflicts: [], show: ["asset-id"], timeline: ["asset-id", "out"],
  reconcile: ["snapshot", "keep"], retire: ["asset-id", "note"],
  confirm: ["asset-id", "observation", "note"], separate: ["observation", "note"],
  unlink: ["asset-id", "observation", "note"],
};

const savedOutput = new Map();
let previousCommand;

function syncForm() {
  const command = $("command").value;
  const formats = FORMATS[command];

  const assessment = command === "scan" || command === "passive";
  if (command !== previousCommand) {
    if (FORMATS[previousCommand]) {
      savedOutput.set(previousCommand, {
        format: val("format"), path: val("outfile"), skip: $("no-history").checked
      });
    }
    if (formats) {
      const choices = assessment ? ["", ...formats] : formats;
      $("format").innerHTML = choices.map(f =>
        `<option value="${f}">${f || "Use configuration"}</option>`).join("");
      const output = savedOutput.get(command);
      $("format").value = output?.format ?? choices[0];
      $("outfile").value = output?.path ?? "";
      $("no-history").checked = output?.skip ?? false;
    }
    previousCommand = command;
  }

  const action = $("action").value;
  const assets = command === "assets";
  const fields = assets ? ($("asset-action").value === "fleet" ? [] : ["site", ...ASSET_FIELDS[$("asset-action").value]])
    : command === "review" ? REVIEW_FIELDS[action] : [];
  if (fields.includes("state") && $("state").value === "accepted") fields.push("until");
  if (fields.includes("asset-format") && $("asset-format").value === "cmdb") fields.push("mapping");
  const visible = new Set(command === "review" || assets
    ? [assets ? "asset-action-row" : "action-row", ...fields.map(id => id + "-row")] : ROWS[command]);
  $("managed-preview").hidden = !visible.has("managed-row") || !val("managed-site");
  if (val("managed-site")) visible.delete("config-row");
  const custom = command === "scan" && val("profile") === "custom";
  $("custom-profile").required = custom;
  if (!custom) visible.delete("custom-profile-row");
  if (val("format") === "table") visible.delete("outfile-row");
  if (command === "report" && $("nodiff").checked) visible.delete("baseline-row");
  const pack = command === "evidence" && $("evidence-action").value === "pack";


  $("out").placeholder = pack ? "New evidence ZIP" : "optional: default under output/";
  if (command === "evidence") {
    if (pack) {
      visible.add("snapshot-row");
      visible.add("out-row");
      visible.delete("bundle-row");
      visible.delete("sha256-row");
      fields.push("snapshot");
    } else visible.delete("capture-row");
  }
  const migrate = command === "history" && $("history-action").value === "migrate";
  if (migrate) visible.delete("limit-row");
  for (const id of ["migrate", "migration-out"]) {
    if (!migrate) visible.delete(id + "-row");
    $(id).required = migrate;
  }
  for (const id of ["site", "until", "mapping", ...Object.values(ASSET_FIELDS).flat(), ...Object.values(REVIEW_FIELDS).flat()]) {
    $(id).required = fields.includes(id) && !["ip", "kind", "out", "keep", "mapping"].includes(id);
  }
  $("bundle").required = fields.includes("bundle") || (command === "evidence" && !pack);
  $("out").required = pack || fields.includes("asset-format");
  if (fields.includes("asset-format")) $("out").placeholder = "New export file";
  $("snapshot").placeholder = command === "review" || assets || pack ? "Explicit snapshot path or name" : "optional: default newest";
  $("start").textContent = command === "review"
    ? $("action").selectedOptions[0].textContent
    : command === "scan" && $("dry-run").checked ? "Preview plan" : "Start " + command;
  for (const row of ALL_ROWS) {
    const label = $(row);
    label.hidden = !visible.has(row);
    for (const control of label.querySelectorAll("input, select")) control.disabled = label.hidden;
  }

  $("target").required = command === "scan" || command === "tags";
  $("pcap").required = command === "passive";
  // A single file path otherwise silently falls back to the latest pair.
  $("from").required = command === "diff" && !!val("to");
  $("to").required = command === "diff" && !!val("from") && !val("from").startsWith("approved:");
}

const val = (id) => $(id).value.trim();
const opt = (args, flag, value) => { if (value) args.push(flag, value); };

function buildArgs() {
  const command = $("command").value;
  const args = [];

  if (command === "evidence") {
    const action = val("evidence-action");
    args.push(action);
    for (const id of action === "pack" ? ["snapshot", "out", "capture"] : ["bundle", "sha256"]) {
      if (val(id)) args.push("--" + id + "=" + val(id));
    }
    return args;
  }
  if (command === "assets") {
    const action = val("asset-action");
    if (action === "fleet") return [action];
    args.push(action, "--site=" + val("site"));
    const fields = [...ASSET_FIELDS[action]];
    if (action === "export" && val("asset-format") === "cmdb" && val("mapping")) fields.push("mapping");
    if (action === "disposition" && val("state") === "accepted") fields.push("until");
    for (const id of fields) {
      if (["out", "keep"].includes(id) && !val(id)) continue;
      args.push("--" + ({"asset-id": "id", "asset-format": "format"}[id] || id) + "=" + val(id));
    }
    return args;
  }
  if (command === "review") {
    const action = val("action");
    args.push(action);
    for (const id of REVIEW_FIELDS[action]) {
      const flag = {"window-start": "start", "window-end": "end"}[id] || id;
      if (val(id)) args.push("--" + flag + "=" + val(id));
    }
    return args;
  }
  if (command === "scan" || command === "passive") {
    opt(args, "--compare", val("baseline"));
    if ($("no-history").checked) args.push("--no-history");
    if (val("nvd") === "live") args.push("--cve-live");
    if (val("nvd") === "refresh") args.push("--cve-refresh");
  }
  if (command === "scan" || command === "tags") {
    args.push(val("target"));
    opt(args, "--scope", val("scope"));
  } else if (command === "passive") {
    args.push("--pcap", val("pcap"));
  } else if (command === "history") {
    if (val("history-action") === "migrate") {
      args.push("--migrate", val("migrate"), "--out", val("migration-out"));
    } else {
      args.push("--limit", val("limit") || "20");
    }
  } else if (command === "diff") {
    opt(args, "--from", val("from"));
    opt(args, "--to", val("to"));
  } else if (command === "drift") {
    opt(args, "--baseline", val("baseline"));
    opt(args, "--latest", val("latest"));
  } else if (command === "report") {
    opt(args, "--snapshot", val("snapshot"));
    opt(args, "--out", val("out"));
    if ($("nodiff").checked) args.push("--no-diff");
    else opt(args, "--baseline", val("baseline"));
  } else if (command === "demo") {
    opt(args, "--out", val("out"));
  }

  if (["scan", "tags", "passive"].includes(command)) {
    if (!val("managed-site")) opt(args, "--config", val("config"));
    if (val("format") !== "table") opt(args, command === "tags" ? "--out" : "--outfile", val("outfile"));
  }
  if (FORMATS[command]) {
    const format = $("format").value;
    const defaultFormat = command === "drift" ? "text" : command === "tags" ? "table" : "";
    if (format && format !== defaultFormat) args.push("--format", format);
  }

  if (command === "scan") {
    opt(args, "--profile", val("profile") === "custom" ? val("custom-profile") : val("profile"));
    opt(args, "--exclude", val("exclude"));
    if ($("dry-run").checked) args.push("--dry-run");
    opt(args, "--snmp-inventory", val("snmp-inventory"));
    if ($("deep").checked) args.push("--deep");
  } else if (command === "tags") {
    args.push("--vendor", $("vendor").value);
    if ($("values").checked) args.push("--values");
  }

  return args;
}

function showReview(data, artifacts = []) {
  const box = $("review-events");
  box.replaceChildren();
  const result = data?.drift || data?.scan?.change_review;
  if (!result?.review) return;
  const snapshot = data.latest_file || artifacts.find(a => a.kind === "snapshot")?.path;
  if (!snapshot) return;
  const heading = document.createElement("h3");
  heading.textContent = result.review.baseline + " - " + result.review.pending + " pending";
  box.append(heading);
  for (const event of result.events) {
    const row = document.createElement("p");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = event.acknowledgement ? "Reopen" : "Acknowledge";
    button.addEventListener("click", () => {
      $("command").value = "review";
      $("action").value = event.acknowledgement ? "reopen" : "ack";
      $("name").value = result.review.baseline;
      $("snapshot").value = snapshot;
      $("event").value = event.event_id;
      $("note").value = "";
      syncForm();
      $("note").focus();
    });
    row.append(button, " " + [event.ip, event.severity, event.summary,
      "maintenance " + event.maintenance].join(" / "));
    box.append(row);
  }
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      "X-OT-Token": token,
      ...(options.headers || {}),
    },
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

let timer = null;
let lastSeq = 0;
let currentJobId = null;

function appendLog(text) {
  $("log").textContent += text + "\n";
  $("log").scrollTop = $("log").scrollHeight;
}

function setBusy(busy) {
  $("start").disabled = busy;
  $("open-job").disabled = busy || !val("jobs");
  $("cancel").disabled = !busy || !currentJobId;
}

async function refreshJobs() {
  const picker = $("jobs");
  try {
    const {jobs} = await api("/api/jobs");
    const selected = picker.value;
    picker.replaceChildren();
    for (const job of jobs.reverse()) {
      const option = document.createElement("option");
      option.value = job.id;
      option.textContent = [job.command, job.status, job.id].join(" / ");
      option.selected = job.id === selected;
      picker.append(option);
    }
    $("jobs-message").textContent = jobs.length ? "" : "No jobs in this server session.";
    $("open-job").disabled = $("start").disabled || !jobs.length;
  } catch (err) {
    $("jobs-message").textContent = err.message;
  }
}

$("recent").addEventListener("toggle", () => {
  if ($("recent").open) refreshJobs();
});
$("refresh-jobs").addEventListener("click", refreshJobs);
$("open-job").addEventListener("click", () => {
  const id = val("jobs");
  if (!id || $("start").disabled) return;
  resetJob(id);
  poll(id).catch(showError);
});

function showError(err) {
  $("status-box").hidden = false;
  $("job-status").textContent = "error";
  appendLog("ERROR: " + (err.message || err));
  currentJobId = null;
  setBusy(false);
}

async function poll(jobId) {
  const data = await api(`/api/jobs/${jobId}/events?after=${lastSeq}`);
  for (const event of data.events) {
    lastSeq = Math.max(lastSeq, event.seq);
    if (event.type === "log") {
      appendLog(event.data.text);
    } else if (event.type === "progress") {
      const { done, total, label } = event.data;
      if (total) {
        $("progress").max = total;
        $("progress").value = done;
      }
      if (label) appendLog(`[${event.data.stage}] ${label}`);
    } else if (event.type === "artifact") {
      appendLog(`[file] ${event.data.kind}: ${event.data.path}`);
    } else if (event.type === "error") {
      appendLog("ERROR: " + event.data.message);
    }
  }
  $("job-status").textContent = data.status;

  if (["done", "failed", "cancelled"].includes(data.status)) {
    clearTimeout(timer);
    currentJobId = null;
    $("cancel").disabled = true;
    const result = await api(`/api/jobs/${jobId}/result`);
    $("result-box").hidden = false;
    if (result.result) {
      if (result.result.command === "review") $("note").value = "";
      showReview(result.result.data, result.result.artifacts);
      renderWorkspace(result.result.command, result.result.data, result.result.artifacts);
      const text = JSON.stringify(result.result.data, null, 2) ?? "null";
      $("result").textContent = text.length > 20000 ? text.slice(0, 20000) + "\n..." : text;
    } else if (result.status === "cancelled") {
      $("result").textContent = "Cancelled — no result was produced.";
    } else {
      $("result").textContent = result.error || `Job ended with status: ${result.status}`;
    }
    setBusy(false);
    if (typeof invalidateDashboard === "function") invalidateDashboard();
    if ($("recent").open) refreshJobs();
  } else {
    timer = setTimeout(() => poll(jobId).catch(showError), 500);
  }
}

function resetJob(id = null) {
  clearTimeout(timer);
  currentJobId = id;
  setBusy(true);
  $("job-id").textContent = id || "";
  $("result-heading").textContent = "Result";
  $("result").textContent = "";
  $("log").textContent = "";
  $("logs").open = true;
  $("raw").open = true;
  $("workspace").replaceChildren();
  $("download").hidden = true;
  $("download").onclick = null;
  $("result-box").hidden = true;
  $("review-events").replaceChildren();
  $("status-box").hidden = false;
  $("job-status").textContent = "starting";
  $("progress").value = 0;
  $("progress").max = 1;
  lastSeq = 0;
}

$("job-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if ($("start").disabled) return;
  resetJob();
  try {
    const body = { command: $("command").value, args: buildArgs() };
    if (["scan", "tags", "passive"].includes(body.command) && val("managed-site")) {
      const [site, revision] = val("managed-site").split("/").map(Number);
      body.managed = {site, revision};
    }
    const started = await api("/api/jobs", { method: "POST", body: JSON.stringify(body) });
    currentJobId = started.id;
    $("job-id").textContent = started.id;
    $("job-status").textContent = started.status;
    $("cancel").disabled = false;
    poll(started.id).catch(showError);
  } catch (err) {
    showError(err);
  }
});

$("cancel").addEventListener("click", async () => {
  if (!currentJobId) return;
  const id = currentJobId;
  $("cancel").disabled = true;
  try {
    await api(`/api/jobs/${id}/cancel`, { method: "POST" });
    if (id === currentJobId) $("job-status").textContent = "cancelling";
  } catch (err) {
    if (id !== currentJobId) return;
    $("cancel").disabled = false;
    appendLog("ERROR: " + (err.message || err));
  }
});

for (const id of ["command", "asset-action", "evidence-action"]) {
  $(id).addEventListener("change", () => {
    $("note").value = "";
    $("capture").value = "";
    $("out").value = "";
    syncForm();
  });
}
for (const id of ["asset-format", "format", "profile", "dry-run", "nodiff", "managed-site"]) {
  $(id).addEventListener("change", syncForm);
}
for (const id of ["from", "to"]) $(id).addEventListener("input", syncForm);
$("state").addEventListener("change", syncForm);
$("history-action").addEventListener("change", syncForm);
$("action").addEventListener("change", () => {
  $("note").value = "";
  syncForm();
});
syncForm();
