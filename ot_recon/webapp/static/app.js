const token = new URLSearchParams(location.search).get("token") || "";
const $ = (id) => document.getElementById(id);

const ROWS = {};
const FORMATS = {};
for (const [command, fields] of Object.entries(COMMAND_FIELDS)) {
  const rows = new Set(fields.map(f => (f.id === "snmp-inventory" ? "snmp" : f.id) + "-row"));
  if (rows.has("config-row")) rows.add("managed-row");
  if (rows.has("profile-row")) rows.add("custom-profile-row");
  if (command === "history") rows.add("history-action-row");
  ROWS[command] = [...rows];
  const format = fields.find(f => f.id === "format");
  if (format) FORMATS[command] = format.choices;
}
for (const fields of Object.values(COMMAND_FIELDS)) {
  for (const field of fields) {
    if (field.workload && !field.switch && field.default != null) {
      Object.assign($(field.id), field.workload, {placeholder:"Default " + field.default});
    }
  }
}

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
  dossier: ["asset-id","dossier-format","out"], profile: ["asset-id","observation","owner","reference","note"],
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
        format: val("format"), path: val("outfile"), skip: $("no-history").checked,
        threshold: val("threshold"), report: val("report-name"), verbose: $("verbose").checked,
        timeout: val("cve-timeout"), nvd: val("nvd")
      });
    }
    $("webhook").value = "";
    $("webhook-timeout").value = "";
    if (formats) {
      const choices = assessment ? ["", ...formats] : formats;
      $("format").innerHTML = choices.map(f =>
        `<option value="${f}">${f || "Use configuration"}</option>`).join("");
      const output = savedOutput.get(command);
      $("format").value = output?.format ?? choices[0];
      $("outfile").value = output?.path ?? "";
      $("report-name").value = output?.report ?? "";
      $("verbose").checked = output?.verbose ?? false;
      $("cve-timeout").value = output?.timeout ?? "";
      $("nvd").value = output?.nvd ?? "";
      $("no-history").checked = output?.skip ?? false;
      const threshold = COMMAND_FIELDS[command].find(f => f.id === "threshold");
      if (threshold) {
        $("threshold").innerHTML = threshold.choices.map(t => `<option>${t}</option>`).join("");
        $("threshold").value = output?.threshold || threshold.default;
      }
    }
    previousCommand = command;
    $("command-help").textContent = COMMAND_FIELDS[command]
      .map(f => [f.flag || f.id, f.help].join("  ")).join("\n\n");
  }

  const action = $("action").value;
  const assets = command === "assets";
  const fields = assets ? ($("asset-action").value === "fleet" ? [] : ["site", ...ASSET_FIELDS[$("asset-action").value]])
    : command === "review" ? REVIEW_FIELDS[action] : [];
  if (fields.includes("state") && $("state").value === "accepted") fields.push("until");
  if (fields.includes("state") && ["planned","controlled","pending"].includes(val("state"))) fields.push("due");
  if (fields.includes("asset-format") && $("asset-format").value === "cmdb") fields.push("mapping");
  const visible = new Set(command === "review" || assets
    ? [assets ? "asset-action-row" : "action-row", ...fields.map(id => id + "-row")] : ROWS[command]);
  if (command === "tags") {
    if (val("vendor") === "siemens") visible.delete("values-row");
    if (val("vendor") === "rockwell") visible.delete("no-blocks-row");
    if (!visible.has("values-row") || !$("values").checked) visible.delete("max-value-tags-row");
  }
  $("managed-preview").hidden = !visible.has("managed-row") || !val("managed-site");
  if (val("managed-site")) visible.delete("config-row");
  const custom = command === "scan" && val("profile") === "custom";
  $("custom-profile").required = custom;
  if (!custom) visible.delete("custom-profile-row");
  if (val("format") === "table") {
    visible.delete("outfile-row");
    visible.delete("report-name-row");
  } else if (assessment && val("report-name")) {
    visible.delete("outfile-row");
  }
  if (command === "report" && $("nodiff").checked) visible.delete("baseline-row");
  if (assessment && (!val("baseline") || (command === "scan" && $("dry-run").checked))) {
    visible.delete("threshold-row");
    visible.delete("webhook-row");
    $("webhook").value = "";
  }
  if (!val("webhook")) visible.delete("webhook-timeout-row");
  const pack = command === "evidence" && $("evidence-action").value === "pack";


  $("out").placeholder = pack ? "New evidence ZIP" : "optional: default under output/";
  if (command === "evidence") {
    if (pack) {
      visible.add("snapshot-row");
      visible.add("out-row");
      visible.delete("bundle-row");
      visible.delete("sha256-row");
      fields.push("snapshot");
    } else {
      visible.delete("capture-row");
      visible.delete("snapshot-row");
      visible.delete("out-row");
    }
  }
  const verifyBackup = command === "storage" && val("operation") === "verify";
  if (!verifyBackup) visible.delete("backup-id-row");
  $("backup-id").required = verifyBackup;
  const migrate = command === "history" && $("history-action").value === "migrate";
  const communications = command === "history" && val("history-action") === "communications";
  if (!communications) visible.delete("communications-row");
  $("communications").required = communications;
  const graph = command === "history" && val("history-action") === "topology";
  const playback = command === "history" && val("history-action") === "playback";
  for (const id of ["playback","against"]) if (!playback) visible.delete(id + "-row");
  $("playback").required = playback;
  $("limit").min = playback ? 2 : 1;
  $("limit").max = playback ? "30" : "";
  if (!graph) visible.delete("topology-file-row");
  $("topology-file").required = graph;
  $("migration-out").placeholder = playback ? "Optional new .html file" : graph ? "New .html file" : "New file outside history";
  if (migrate || communications || graph) visible.delete("limit-row");
  for (const id of ["migrate", "migration-out"]) {
    const enabled = migrate || ((graph || playback) && id === "migration-out");
    if (!enabled) visible.delete(id + "-row");
    $(id).required = enabled && !playback;
  }
  for (const id of ["site", "until", "mapping", ...Object.values(ASSET_FIELDS).flat(), ...Object.values(REVIEW_FIELDS).flat()]) {
    $(id).required = fields.includes(id) && !["ip", "kind", "out", "keep", "mapping"].includes(id);
  }
  $("bundle").required = fields.includes("bundle") || (command === "evidence" && !pack);
  $("out").required = pack || fields.includes("asset-format");
  if (assets && val("asset-action") === "profile") {
    $("owner").required = $("reference").required = false;
  }
  if (assets && val("asset-action") === "dossier") $("out").placeholder = "Optional .html or .pdf file";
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

  for (const id of ["target", "pcap"]) {
    $(id).required = COMMAND_FIELDS[command].some(f => f.id === id && f.required);
  }
  // A single file path otherwise silently falls back to the latest pair.
  $("from").required = command === "diff" && !!val("to");
  $("to").required = command === "diff" && !!val("from") && !val("from").startsWith("approved:");
  updateRunReview();
}

const val = (id) => $(id).value.trim();
function buildArgs(selected = null) {
  const command = val("command");
  const fields = COMMAND_FIELDS[command];
  const args = [];
  function add(id, value, ...tokens) {
    args.push(...tokens);
    if (selected) selected.set(id, value);
  }
  if (["assets", "review", "evidence"].includes(command)) {
    const action = val(fields[0].id);
    add(fields[0].id, action, action);
    let inputs;
    if (command === "assets") {
      inputs = action === "fleet" ? [] : ["site", ...ASSET_FIELDS[action]];
      if (action === "export" && val("asset-format") === "cmdb") inputs.push("mapping");
      if (action === "disposition" && val("state") === "accepted") inputs.push("until");
      if (action === "disposition" && ["planned","controlled","pending"].includes(val("state"))) inputs.push("due");
    } else if (command === "review") inputs = REVIEW_FIELDS[action];
    else inputs = action === "pack" ? ["snapshot", "out", "capture"] : ["bundle", "sha256"];
    for (const id of inputs) {
      if (val(id)) add(id, val(id), fields.find(f => f.id === id).flag + "=" + val(id));
    }
    return args;
  }

  for (const field of fields) {
    const {id, flag} = field;
    if ($(id).disabled) continue;
    if (!flag) {
      add(id, val(id), val(id));
      continue;
    }
    if (id === "nvd") {
      if (flag === "--cve-" + val(id)) add(id, val(id), flag);
      continue;
    }
    if (field.switch) {
      if ($(id).checked) add(id, "Enabled", flag);
      continue;
    }
    let value = val(id);
    if (id === "profile" && value === "custom") value = val("custom-profile");
    if (id === "limit" && !value) value = String(field.default);
    if (["format", "threshold"].includes(id) && value === field.default) continue;
    if (value && field.workload) {
      const number = Number(value);
      const {min, max, step} = field.workload;
      if (!Number.isFinite(number) || number < min || number > max ||
          (step === 1 && !Number.isInteger(number))) {
        throw new Error("Check " + id + " in Advanced workload limits (" + min + " to " + max + ").");
      }
      value = String(number);
    }
    if (value) add(id, value, flag, value);
  }
  return args;
}

function workloadFields() {
  return COMMAND_FIELDS[val("command")].filter(field => field.workload);
}

function updateRunReview() {
  const command = val("command");
  const limits = workloadFields().filter(field => !$(field.id).disabled);
  $("workload").hidden = !limits.length;
  const active = limits.filter(f => f.switch ? $(f.id).checked : val(f.id));
  $("workload-count").textContent = active.length ? "(" + active.length + " selected)" : "";
  if (command === "tags") {
    $("workload-hint").textContent = limits.filter(f => !f.switch)
      .map(f => f.help + ". Range " + f.workload.min + " to " + f.workload.max + ".").join(" ") +
      " Only settings applicable to the selected vendor are submitted.";
  } else if (command === "scan") {
    $("workload-hint").textContent = "One worker serializes fingerprinting for this run. Leave unchanged to inherit concurrency.";
  }
  if (!$("run-review").open) return;
  const box = $("review-settings");
  const selected = new Map();
  box.replaceChildren();
  try {
    buildArgs(selected);
  } catch (err) {
    box.append(element("p", err.message, "attention"));
    return;
  }
  const list = element("dl");
  function line(label, value) {
    list.append(element("dt", label), element("dd", value));
  }
  line("Workflow", command);
  if (["scan", "passive", "tags"].includes(command)) {
    if (val("managed-site")) line("Managed site", $("managed-site").selectedOptions[0].textContent);
    else if (!val("config")) line("Configuration", "Base settings");
  }
  if (command === "scan" && !selected.has("workers")) line("Concurrency", "Inherit profile or configuration");
  if (command === "scan" || command === "passive") {
    const preview = command === "scan" && $("dry-run").checked;
    line("Snapshot", preview ? "Preview only" : $("no-history").checked ? "Skipped" : "Save");
    if (!val("format")) line("Output format", "Inherit configuration");
    if (!val("nvd")) line("Online lookup", "Inherit configuration");
  }
  for (const field of COMMAND_FIELDS[command]) {
    if ($(field.id).disabled || selected.has(field.id) || field.switch || field.default == null) continue;
    if (["format","threshold","timeout","max-value-tags","webhook-timeout"].includes(field.id))
      selected.set(field.id, field.default + " (default)");
  }
  for (const [id, value] of selected) {
    const label = $(id + "-row")?.firstChild?.textContent?.trim() || id.replaceAll("-", " ");
    line(label, ["webhook", "note"].includes(id) ? "Provided" : value || "Required");
  }
  box.append(list);
  if (selected.has("webhook")) box.append(element("p", "This workflow can send change details to the selected destination.", "attention"));
  if (val("command") === "tags" && selected.has("values"))
    box.append(element("p", "Current values may contain sensitive process data.", "attention"));
  if ($("job-form").querySelector(":invalid"))
    box.append(element("p", "Complete the required fields and correct invalid settings before starting.", "attention"));
}

$("run-review").ontoggle = updateRunReview;
$("job-form").addEventListener("input", updateRunReview);
$("job-form").addEventListener("invalid", event => {
  if ($("workload").contains(event.target)) $("workload").open = true;
}, true);
$("job-form").addEventListener("change", updateRunReview);
$("reset-workload").onclick = () => {
  for (const f of workloadFields()) {
    if (f.switch) $(f.id).checked = false;
    else $(f.id).value = "";
  }
  $("managed-preview").open = false;
  syncForm();
};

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
      option.textContent = [job.command, job.status, job.outcome?.state === "threshold_met" && "threshold met", job.id]
        .filter(Boolean).join(" / ");
      option.selected = job.id === selected;
      picker.append(option);
    }
    $("jobs-message").textContent = jobs.length ? "" : "No Web jobs in this output folder.";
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

function showOutcome(outcome) {
  const box = $("outcome");
  box.hidden = !outcome;
  if (!outcome) return;
  const messages = {completed:"Completed", threshold_met:"Drift threshold reached",
    changes:"Changes observed", no_changes:"No changes observed", not_evaluated:"Drift not evaluated",
    failed:"Execution failed", interrupted:"Interrupted / check artifacts before repeating work", cancelled:"Cancelled"};
  const notes = [...(outcome.limitations || []), ...(outcome.coverage_gaps || [])];
  const summary = [messages[outcome.state] || outcome.state];
  if (outcome.threshold && outcome.threshold !== "none") summary.push("Threshold " + outcome.threshold);
  if (outcome.notification) summary.push("Notification " + outcome.notification);
  if (outcome.worst) summary.push("Highest severity " + outcome.worst);
  if (outcome.exit_code != null) summary.push("Exit code " + outcome.exit_code);
  box.className = notes.length || outcome.exit_code ? "attention" : "";
  box.textContent = [summary.join(" / "), ...notes].join("\n");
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
  const stopping = data.cancel_requested && ["running","queued"].includes(data.status);
  $("job-status").textContent = stopping ? "cancelling" : data.status;
  if (stopping) $("cancel").disabled = true;
  $("job-recovery").textContent = data.history_error || (data.restored ?
    "Restored from job history. Raw logs are available only in the original server session." : "");

  if (["done", "failed", "cancelled"].includes(data.status)) {
    clearTimeout(timer);
    currentJobId = null;
    $("cancel").disabled = true;
    const result = await api(`/api/jobs/${jobId}/result`);
    $("result-box").hidden = false;
    showOutcome(result.outcome || result.result?.outcome);
    if (result.result) {
      if (result.result.command === "review") $("note").value = "";
      if (result.result.command === "drift") {
        const format = result.result.output_format;
        $("drift-download").hidden = false;
        $("drift-download").textContent = "Save drift " + format.toUpperCase();
        $("drift-download").onclick = () => saveDrift(jobId, format);
      }
      showReview(result.result.data, result.result.artifacts);
      renderWorkspace(result.result.command, result.result.data, result.result.artifacts);
      const text = JSON.stringify(result.result.data, null, 2) ?? "null";
      $("result").textContent = text.length > 20000 ? text.slice(0, 20000) + "\n..." : text;
    } else if (result.status === "done" && result.restored) {
      $("result").textContent = "Completed. This result was session-only. Check recorded artifact paths in the job log.";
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
  $("drift-download").hidden = true;
  $("drift-download").onclick = null;
  $("download").hidden = true;
  $("download").onclick = null;
  $("result-box").hidden = true;
  $("review-events").replaceChildren();
  $("status-box").hidden = false;
  $("job-status").textContent = "starting";
  $("job-recovery").textContent = "";
  $("outcome").hidden = true;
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
    if (val("webhook")) {
      $("webhook").value = "";
      syncForm();
    }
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
    $("owner").value = $("reference").value = $("due").value = "";
    $("note").value = "";
    $("capture").value = "";
    $("out").value = "";
    syncForm();
  });
}
for (const id of ["asset-format", "format", "profile", "dry-run", "nodiff", "managed-site", "webhook", "vendor", "values"]) {
  $(id).addEventListener("change", syncForm);
}
for (const id of ["from", "to", "baseline", "report-name"]) $(id).addEventListener("input", syncForm);
$("app-version").textContent = "v" + APP_VERSION;
$("system-info").ontoggle = async () => {
  if (!$("system-info").open) return;
  try {
    const info = await api("/api/commands");
    $("packages").textContent = Object.entries(info.packages)
      .map(([name, installed]) => name + (installed ? " available" : " missing")).join(" / ");
  } catch (err) { $("packages").textContent = err.message; }
};
async function loadDestinations() {
  const picker = $("webhook");
  try {
    const {names, error} = await api("/api/notifications");
    for (const name of names) {
      const option = document.createElement("option");
      option.value = name;
      option.textContent = name;
      picker.append(option);
    }
    $("notification-note").textContent = error || (names.length
      ? "Sends drift events, including device details, regardless of threshold."
      : "No named destinations configured.");
  } catch {
    $("notification-note").textContent = "Notification destinations unavailable.";
  }
}

async function saveDrift(jobId, format) {
  try {
    const response = await fetch(`/api/jobs/${jobId}/drift-export`, {headers:{"X-OT-Token":token}});
    if (!response.ok) throw new Error("Drift export unavailable.");
    const link = document.createElement("a");
    link.href = URL.createObjectURL(await response.blob());
    link.download = "drift-" + jobId + "." + (format === "text" ? "txt" : format);
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  } catch (err) {
    $("logs").open = true;
    appendLog(err.message);
  }
}

document.addEventListener("DOMContentLoaded", loadDestinations);
$("state").addEventListener("change", syncForm);
$("operation").addEventListener("change", syncForm);
$("history-action").addEventListener("change", syncForm);
$("action").addEventListener("change", () => {
  $("note").value = "";
  syncForm();
});
syncForm();
