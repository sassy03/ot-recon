// History is shared across local Web launchers. Opening a job never submits work.
let centerTimer;
let centerRequest = 0;
let historyRows = [];
let historySignature;

function stopJobCenter() {
  ++centerRequest;
  if (centerTimer !== undefined) clearTimeout(centerTimer);
  centerTimer = undefined;
}

function openTrackedJob(row) {
  if ($("start").disabled && currentJobId !== row.id) {
    $("center-status").textContent = "Finish viewing the current workflow before opening another result.";
    return;
  }
  navigate("workflows");
  if (currentJobId !== row.id) {
    resetJob(row.id);
    poll(row.id).catch(showError);
  }
  $("status-box").scrollIntoView({block:"start"});
}

async function cancelTrackedJob(row) {
  if (!confirm("Request cancellation of " + row.command + " job #" + row.id +
    "? Work stops at a cancellation checkpoint. Files already written may remain.")) return;
  stopJobCenter();
  const ticket = centerRequest;
  try {
    await api("/api/jobs/" + encodeURIComponent(row.id) + "/cancel", {method:"POST"});
  } catch (err) {
    if (ticket === centerRequest) {
      $("center-status").textContent = err.message;
      centerTimer = setTimeout(loadJobCenter, 3000);
    }
    return;
  }
  if (ticket === centerRequest) await loadJobCenter();
}

function jobState(row) {
  return row.outcome?.state === "interrupted" ? "interrupted" : row.status;
}

function jobDuration(row) {
  const seconds = Math.max(0, Math.floor((row.finished || Date.now()/1000) - (row.started || row.created)));
  return Math.floor(seconds/60) + "m " + seconds%60 + "s";
}

function paintJobHistory() {
  const status = val("center-filter"), command = val("center-command");
  const rows = historyRows.filter(row => (!command || row.command === command) &&
    (!status || jobState(row) === status || row.outcome?.state === status));
  const box = $("center-history");
  box.replaceChildren();
  table("Finished jobs", ["Job", "Started (local)", "Duration", "Status", "Outcome", "Evidence", "Result"],
    rows, row => {
      const evidence = element("div");
      if (row.history_error) evidence.append(element("p", row.history_error));
      if (row.error) evidence.append(element("p", row.error));
      if (row.progress) evidence.append(element("span", row.progress.stage));
      evidence.append(details("Record / " + row.artifacts.length + " files", row));
      return ["#" + row.id + " / " + row.command, new Date((row.started || row.created)*1000).toLocaleString(),
        jobDuration(row), jobState(row), row.outcome?.state, evidence,
        buttons({[row.result_available ? "Open result" : "Open record"]: () => openTrackedJob(row)})];
    }, box);
  if (!rows.length) box.append(element("p", "No matching completed records."));
}

function paintActiveJob(row) {
  const box = $("center-active");
  box.replaceChildren();
  if (!row) return;
  const heading = "#" + row.id + " / " + row.command + " / " + (row.cancel_requested ? "Cancellation requested" : row.status);
  box.append(element("h3", heading), element("p", "Elapsed " + jobDuration(row)));
  const progress = element("progress");
  progress.setAttribute("aria-label", "Current stage");
  const stage = row.progress;
  if (stage?.total > 0) {
    progress.max = stage.total;
    progress.value = stage.done;
  }
  box.append(progress, element("p", stage ?
    [stage.stage, stage.total ? stage.done + " / " + stage.total : "", stage.label].filter(Boolean).join(" / ") :
    "Waiting for a stage update."));
  if (row.history_error) box.append(element("p", row.history_error));
  if (row.artifacts.length) box.append(details("Files written", row.artifacts));
  const actions = {Follow: () => openTrackedJob(row)};
  if (!row.cancel_requested) actions.Cancel = () => cancelTrackedJob(row);
  box.append(buttons(actions));
}

async function loadJobCenter() {
  stopJobCenter();
  const ticket = centerRequest;
  $("dashboard-status").textContent = "Web execution history";
  try {
    const {jobs} = await api("/api/jobs");
    if (ticket !== centerRequest) return;
    const active = jobs.find(j => ["running","queued"].includes(j.status));
    $("center-status").textContent = active ? "One active job. Stage progress updates automatically." :
      "No active Web job. Interrupted work is never restarted automatically.";
    paintActiveJob(active);
    const rows = jobs.filter(j => !["running","queued"].includes(j.status)).reverse();
    const signature = JSON.stringify(rows);
    if (signature !== historySignature) {
      historySignature = signature;
      historyRows = rows;
      const picker = $("center-command");
      const selected = picker.value;
      picker.replaceChildren();
      option(picker, "", "All workflows");
      const names = [...new Set(rows.map(j => j.command))].sort();
      for (const command of names) option(picker, command, command);
      if (names.includes(selected)) picker.value = selected;
      paintJobHistory();
    }
    centerTimer = setTimeout(loadJobCenter, active ? 1500 : 10000);
  } catch (err) {
    if (ticket !== centerRequest) return;
    $("center-status").textContent = "History unavailable. " + err.message;
    $("center-active").replaceChildren();
    $("center-history").replaceChildren();
    historySignature = undefined;
    centerTimer = setTimeout(loadJobCenter, 10000);
  }
}

$("center-filter").onchange = $("center-command").onchange = paintJobHistory;
