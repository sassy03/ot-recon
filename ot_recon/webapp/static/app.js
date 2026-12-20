const token = new URLSearchParams(location.search).get("token") || "";
const $ = (id) => document.getElementById(id);

const FORMATS = {
  scan: ["table", "json", "csv", "html", "all"],
  tags: ["table", "json", "csv", "all"],
  passive: ["table", "json", "csv", "html", "all"],
  drift: ["text", "json", "csv"],
};

const ROWS = {
  scan: ["target-row", "format-row", "profile-row", "deep-row"],
  tags: ["target-row", "format-row", "vendor-row", "values-row"],
  passive: ["pcap-row", "format-row"],
  drift: ["baseline-row", "latest-row", "format-row"],
  diff: ["from-row", "to-row"],
  history: ["limit-row"],
  report: ["snapshot-row", "out-row", "nodiff-row"],
  demo: ["out-row"],
};

const ALL_ROWS = [...new Set(Object.values(ROWS).flat())];

function syncForm() {
  const command = $("command").value;
  const formats = FORMATS[command];

  if (formats) {
    $("format").innerHTML = formats
      .map((f) => `<option value="${f}">${f}</option>`)
      .join("");
  }

  const visible = new Set(ROWS[command]);
  for (const row of ALL_ROWS) {
    $(row).hidden = !visible.has(row);
  }

  $("target").required = command === "scan" || command === "tags";
  $("pcap").required = command === "passive";
}

const val = (id) => $(id).value.trim();
const opt = (args, flag, value) => { if (value) args.push(flag, value); };

function buildArgs() {
  const command = $("command").value;
  const args = [];

  if (command === "scan" || command === "tags") {
    args.push(val("target"));
  } else if (command === "passive") {
    args.push("--pcap", val("pcap"));
  } else if (command === "history") {
    args.push("--limit", val("limit") || "20");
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
  } else if (command === "demo") {
    opt(args, "--out", val("out"));
  }

  if (FORMATS[command]) {
    const format = $("format").value;
    const defaultFormat = command === "drift" ? "text" : "table";
    if (format && format !== defaultFormat) args.push("--format", format);
  }

  if (command === "scan") {
    args.push("--profile", $("profile").value);
    if ($("deep").checked) args.push("--deep");
  } else if (command === "tags") {
    args.push("--vendor", $("vendor").value);
    if ($("values").checked) args.push("--values");
  }

  return args;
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

function showError(err) {
  $("status-box").hidden = false;
  $("job-status").textContent = "error";
  appendLog("ERROR: " + (err.message || err));
  $("start").disabled = false;
  $("cancel").disabled = true;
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
    $("start").disabled = false;
    $("cancel").disabled = true;
    const result = await api(`/api/jobs/${jobId}/result`);
    $("result-box").hidden = false;
    if (result.result) {
      const text = JSON.stringify(result.result.data, null, 2) ?? "null";
      $("result").textContent = text.length > 20000 ? text.slice(0, 20000) + "\n..." : text;
    } else if (result.status === "cancelled") {
      $("result").textContent = "Cancelled — no result was produced.";
    } else {
      $("result").textContent = result.error || `Job ended with status: ${result.status}`;
    }
  } else {
    timer = setTimeout(() => poll(jobId).catch(showError), 500);
  }
}

$("job-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  clearTimeout(timer);
  $("start").disabled = true;
  $("cancel").disabled = true;
  currentJobId = null;
  $("log").textContent = "";
  $("result-box").hidden = true;
  $("status-box").hidden = false;
  $("job-status").textContent = "starting";
  $("progress").value = 0;
  $("progress").max = 1;
  lastSeq = 0;

  try {
    const body = { command: $("command").value, args: buildArgs() };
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
  $("cancel").disabled = true;
  try {
    await api(`/api/jobs/${currentJobId}/cancel`, { method: "POST" });
    $("job-status").textContent = "cancelling";
  } catch (err) {
    appendLog("ERROR: " + (err.message || err));
  }
});

$("command").addEventListener("change", syncForm);
syncForm();
