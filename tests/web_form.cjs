// Run the real form script with a minimal DOM built from the shipped markup.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const read = name => fs.readFileSync(__dirname + "/../ot_recon/webapp/static/" + name, "utf8");
const fields = Object.fromEntries([...read("index.html").matchAll(/id="([^"]+)"/g)]
  .map(([, id]) => [id, {value: "", addEventListener() {}, querySelectorAll() { return []; }}]));
for (const [, row, id] of read("index.html").matchAll(/<label id="([^"]+)"[^>]*>[^<]*<(?:input|select)[^>]*? id="([^"]+)"/g)) {
  fields[row].querySelectorAll = () => [fields[id]];
}
fields.command.value = "history";
fields["history-action"].value = "list";
const context = {document: {addEventListener() {}, getElementById: id => fields[id]}, URLSearchParams, location: {search: ""}};
vm.runInNewContext(read("commands.js"), context);
vm.runInNewContext(read("app.js"), context);
assert.deepEqual([...context.buildArgs()], ["--limit", "20"]);
fields["history-action"].value = "migrate";
context.syncForm();
assert.equal(fields["limit-row"].hidden, true);
assert.equal(fields.migrate.required, true);
assert.equal(fields["migration-out"].required, true);
fields["history-action"].value = "playback";
context.syncForm();
fields.playback.value = "last.json";
fields.against.value = "first.json";
assert.equal(fields["migration-out"].required, false);
assert.deepEqual([...context.buildArgs()], ["--limit", "20", "--playback", "last.json", "--against", "first.json"]);
fields["history-action"].value = "topology";
context.syncForm();
fields["topology-file"].value = "plant.json";
fields["migration-out"].value = "map.html";
assert.deepEqual([...context.buildArgs()], ["--topology", "plant.json", "--out", "map.html"]);
fields["history-action"].value = "migrate";
context.syncForm();
fields.migrate.value = "old file.json";
fields["migration-out"].value = "copy.json";
assert.deepEqual([...context.buildArgs()], ["--migrate", "old file.json", "--out", "copy.json"]);
fields["history-action"].value = "list";
context.syncForm();
assert.equal(fields.migrate.required, false);
assert.equal(fields["migration-out"].required, false);
assert.deepEqual([...context.buildArgs()], ["--limit", "20"]);

fields.command.value = "assets";
fields["asset-action"].value = "confirm";
fields.site.value = "line1";
fields["asset-id"].value = "ASSET-000001";
fields.observation.value = "3";
fields.note.value = "work order";
context.syncForm();
assert.equal(fields.note.required, true);
assert.deepEqual([...context.buildArgs()], ["confirm", "--site=line1", "--id=ASSET-000001",
  "--observation=3", "--note=work order"]);
fields["asset-action"].value = "list";
context.syncForm();
assert.equal(fields.note.required, false);
assert.deepEqual([...context.buildArgs()], ["list", "--site=line1"]);

fields["asset-action"].value = "timeline";
context.syncForm();
assert.equal(fields["out-row"].hidden, false);
assert.deepEqual([...context.buildArgs()], ["timeline", "--site=line1", "--id=ASSET-000001"]);
fields.out.value = "local report.html";
assert.equal(context.buildArgs().at(-1), "--out=local report.html");

fields.command.value = "evidence";
fields["evidence-action"].value = "pack";
fields.snapshot.value = "run.json";
fields.out.value = "test.zip";
context.syncForm();
assert.equal(fields.snapshot.required, true);
assert.deepEqual([...context.buildArgs()], ["pack", "--snapshot=run.json", "--out=test.zip"]);
fields["evidence-action"].value = "verify";
fields.bundle.value = "test.zip";
context.syncForm();
assert.equal(fields.snapshot.required, false);
assert.equal(fields.out.required, false);
assert.deepEqual([...context.buildArgs()], ["verify", "--bundle=test.zip"]);

fields.command.value = "assets";
fields["asset-action"].value = "disposition";
fields.state.value = "accepted";
fields.until.value = "2030-01-01T00:00:00Z";
context.syncForm();
assert.equal(fields.until.required, true);
assert.equal(context.buildArgs().at(-1), "--until=2030-01-01T00:00:00Z");
fields.state.value = "reopened";
context.syncForm();
assert.equal(fields.until.required, false);
assert(!context.buildArgs().some(a => a.startsWith("--until")));


// Exercise the result renderer without launching a browser or sending a request.
class Element {
  constructor(tag) { this.tag = tag; this.children = []; this.value = ""; }
  get childElementCount() { return this.children.length; }
  append(...items) { this.children.push(...items); }
  replaceChildren() { this.children = []; }
  child(tag) { const item = new Element(tag); this.append(item); return item; }
  createTHead() { return this.child("thead"); }
  createTBody() { return this.child("tbody"); }
  insertRow() { return this.child("tr"); }
  insertCell() { return this.child("td"); }
  *walk() {
    yield this;
    for (const item of this.children) if (item instanceof Element) yield* item.walk();
  }
}
context.document.createElement = tag => new Element(tag);
fields.workspace = new Element("div");
fields["job-form"].scrollIntoView = () => {};
fields["result-heading"].focus = fields.start.focus = () => {};
vm.runInNewContext(read("workspace.js"), context);
const find = tag => [...fields.workspace.walk()].filter(e => e.tag === tag);
const inventory = Array.from({length: 55}, (_, i) => ({id: "asset-" + i, latest_ip: "IP-" + i}));
context.renderWorkspace("assets", {site: "line1", assets: inventory});
assert.equal(find("tbody")[0].children.length, 50);
const filter = find("input")[0];
filter.value = "IP-54";
filter.oninput();
assert.equal(find("tbody")[0].children.length, 1);
find("button").find(b => b.textContent === "Timeline").onclick();
assert.deepEqual([...context.buildArgs()], ["timeline", "--site=line1", "--id=asset-54"]);
const timeline = [1, 2].map(n => ({observation:n, source:"<script>", evidence:{model:"<img>"},
  events:[{kind:"observed"}]}));
context.renderWorkspace("assets", {site:"line1", timeline, journal:[]});
assert.equal(find("select").length, 2);
assert.equal(find("script").length, 0);
assert(find("pre")[0].textContent.includes("<img>"));
context.renderWorkspace("assets", {site:"line1", id:"asset-54", observation:7,
  findings:[{finding:"f", detail:{finding:"label"}, state:"observed"}]});
find("button").find(b => b.textContent === "Decide").onclick();
assert(context.buildArgs().includes("--finding=f"));
assert(context.buildArgs().includes("--observation=7"));

context.renderWorkspace("assets", {sites:[{site:"a", runs:2, active:1, retired:0, pending:0}]});
find("button").find(b => b.textContent === "Archive").onclick();
assert.deepEqual([...context.buildArgs()], ["runs", "--site=a"]);
fields["asset-action"].value = "import";
context.syncForm();
assert(fields.sha256.required && fields.bundle.required);
fields.command.value = "evidence";
fields["evidence-action"].value = "verify";
context.syncForm();
assert(fields.bundle.required && !fields.sha256.required);

fields.command.value = "assets";
fields["asset-action"].value = "export";
fields["asset-format"].value = "cmdb";
fields.mapping.value = "profile.json";
context.syncForm();
assert(fields.out.required);
assert.equal(fields.mapping.required, false);
assert(context.buildArgs().includes("--mapping=profile.json"));
fields["asset-format"].value = "stix";
context.syncForm();
assert(context.buildArgs().includes("--format=stix"));
assert(!context.buildArgs().includes("--mapping=profile.json"));

context.renderWorkspace("report", {iec62443: {limitations: ["Coverage incomplete"], requirements: [
  {id: "FR 5", name: "Restricted Data Flow", status: "Adverse evidence observed",
   evidence: [{source:"<script>"}], recommendation: "Review policy"}
]}});
assert.equal(find("tbody")[0].children.length, 1);
assert.equal(find("script").length, 0);
assert(find("pre")[0].textContent.includes("<script>"));

for (const command of ["scan", "passive"]) {
  fields.command.value = command;
  context.syncForm();
  assert.equal(fields["nvd-row"].hidden, false);
  for (const mode of ["live", "refresh", ""]) {
    fields.nvd.value = mode;
    assert.deepEqual([...context.buildArgs()].filter(x => x.startsWith("--cve-")),
      mode ? ["--cve-" + mode] : []);
  }
}

const protocolHost = {ip:"192.0.2.10", protocol_evidence:{CIP:{
  counts:{observed:1, incomplete:2}, observations:[{slot:0, fields:{product_name:"<img>", product_code:0}}]
}}};
for (const result of [{hosts:[protocolHost]}, {hosts:1, protocol_hosts:[protocolHost]}]) {
  context.renderWorkspace("scan", result);
  assert(find("h3").some(e => e.textContent.includes("Protocol identity evidence")));
  assert(find("pre")[0].textContent.includes("<img>"));
  assert.equal(find("img").length, 0);
  assert.equal(find("tbody")[0].children.length, 1);
}

fields.command.value = "scan";
context.syncForm();
assert.equal(fields["snmp-row"].hidden, false);
fields["snmp-inventory"].value = "C:/exports/monitor data.json";
assert(context.buildArgs().includes("--snmp-inventory"));
assert(context.buildArgs().includes("C:/exports/monitor data.json"));
fields.command.value = "passive";
context.syncForm();
assert.equal(fields["snmp-row"].hidden, true);
assert(!context.buildArgs().includes("--snmp-inventory"));

fields.command.value = "scan";
fields.target.value = "192.0.2.1";
fields["snmp-inventory"].value = "";
context.syncForm();
assert.deepEqual([...context.buildArgs()], ["192.0.2.1"]);
assert.equal(fields.limit.disabled, true);
fields.config.value = "site config.yaml";
fields.profile.value = "custom";
fields["custom-profile"].value = "line1";
fields.scope.value = "192.0.2.0/24";
fields.exclude.value = "192.0.2.2";
fields["dry-run"].checked = true;
fields["no-history"].checked = true;
fields.format.value = "html";
fields.outfile.value = "reports/line one";
context.syncForm();
assert.equal(fields["custom-profile"].required, true);
assert.deepEqual([...context.buildArgs()], ["--no-history", "192.0.2.1", "--scope", "192.0.2.0/24",
  "--config", "site config.yaml", "--outfile", "reports/line one", "--format", "html",
  "--profile", "line1", "--exclude", "192.0.2.2", "--dry-run"]);
fields.command.value = "passive";
fields.pcap.value = "example.pcap";
context.syncForm();
assert.equal(fields["custom-profile"].disabled, true);
assert.deepEqual([...context.buildArgs()], ["--pcap", "example.pcap", "--config", "site config.yaml"]);
fields.format.value = "table";
context.syncForm();
assert.equal(fields.outfile.disabled, true);
assert(context.buildArgs().includes("table"));
fields.command.value = "scan";
fields.profile.value = "standard";
context.syncForm();
assert.equal(fields.format.value, "html");
assert.equal(fields.outfile.value, "reports/line one");
assert(context.buildArgs().includes("standard"));
context.renderWorkspace("scan", {plan:"Example plan"});
assert.equal(find("pre")[0].textContent, "Example plan");
context.renderWorkspace("passive", {hosts:[{ip:"192.0.2.1", vendor:"<img>", risk_score:0}]},
  [{kind:"snapshot", path:"snapshot one.json"}]);
assert(find("td").some(td => td.children.includes("0")));
assert.equal(find("img").length, 0);
fields.nodiff.checked = true;
fields.baseline.value = "old";
find("button").find(b => b.textContent === "Report").onclick();
assert.deepEqual([...context.buildArgs()], ["--snapshot", "snapshot one.json"]);
context.prepare("demo", {format:"pdf"});
assert.deepEqual([...context.buildArgs()], ["--format", "pdf"]);
context.prepare("report", {snapshot:"snapshot one.json", format:"pdf"});
assert.deepEqual([...context.buildArgs()], ["--snapshot", "snapshot one.json", "--format", "pdf"]);
fields.format.value = "html";
fields.nodiff.checked = true;
context.syncForm();
assert(fields.baseline.disabled);

async function checkJobs() {
  fields.jobs = new Element("select");
  fields["review-events"] = new Element("div");
  const requests = [];
  context.clearTimeout = () => {};
  context.fetch = async path => {
    requests.push(path);
    const response = path === "/api/jobs" ? {jobs:[{command:"history", id:"abc", status:"done"}]}
      : path.endsWith("/result") ? {status:"done", result:{command:"history", data:{snapshots:[]}}}
      : {status:"done", events:[]};
    return {ok:true, json:async () => response};
  };
  await context.refreshJobs();
  assert.equal(fields.jobs.children[0].value, "abc");
  fields.jobs.value = "abc";
  context.resetJob("abc");
  assert(fields.start.disabled && fields["open-job"].disabled);
  await context.poll("abc");
  assert.equal(fields.start.disabled, false);
  assert.equal(fields["result-heading"].textContent, "history");
  assert.deepEqual(requests, ["/api/jobs", "/api/jobs/abc/events?after=0", "/api/jobs/abc/result"]);
}
checkJobs().catch(error => { console.error(error); process.exitCode = 1; });

fields.command.value = "diff";
fields.from.value = "earlier.json";
context.syncForm();
assert(fields.to.required);
fields.from.value = "approved:line1";
context.syncForm();
assert.equal(fields.to.required, false);
context.renderWorkspace("diff", {baseline_timestamp:"then", latest_timestamp:"now",
  unobserved_hosts:["192.0.2.2"], host_changes:{"192.0.2.3":{identity_unavailable:["model"]}},
  limitations:["Partial coverage"]});
assert(find("p").some(p => p.textContent === "Partial coverage"));
assert(find("td").some(td => td.children.includes("Unobserved")));
assert(!find("td").some(td => td.children.includes("Removed")));

fields.command.value = "passive";
fields["managed-site"].value = "2/7";
context.syncForm();
assert(fields["config-row"].hidden && fields.config.disabled);
assert(!fields["managed-preview"].hidden);
assert(!context.buildArgs().includes("--config"));
fields.command.value = "report";
context.syncForm();
assert(fields["managed-row"].hidden && fields["managed-preview"].hidden);
fields.command.value = "passive";
fields["managed-site"].value = "";
context.syncForm();
assert(context.buildArgs().includes("--config"));

fields.baseline.value = "approved:one";
context.syncForm();
fields.threshold.value = "medium";
assert(context.buildArgs().includes("--fail-on-drift"));
fields.baseline.value = "";
context.syncForm();
assert(!context.buildArgs().includes("--fail-on-drift"));
fields.command.value = "drift";
context.syncForm();
assert.equal(fields.threshold.value, "none");
fields.threshold.value = "high";
assert(context.buildArgs().includes("--fail-on"));
context.showOutcome({state:"threshold_met", exit_code:3, threshold:"high", limitations:["Partial observation"]});
assert(fields.outcome.textContent.includes("threshold reached"));
assert(fields.outcome.textContent.includes("Partial observation"));
context.showOutcome(null);
assert(fields.outcome.hidden);
fields.command.value = "evidence";
fields["evidence-action"].value = "verify";
context.syncForm();
assert(fields["snapshot-row"].hidden && fields["out-row"].hidden);

fields.command.value = "passive";
context.syncForm();
fields.format.value = "all";
fields["report-name"].value = "line one";
fields["cve-timeout"].value = "12";
fields.verbose.checked = true;
fields.outfile.value = "stale";
fields.baseline.value = "approved:line1";
fields.webhook.value = "ops";
fields["webhook-timeout"].value = "6";
context.syncForm();
const configured = [...context.buildArgs()];
for (const arg of ["--report-name", "line one", "--verbose", "--cve-timeout", "12",
                   "--webhook", "ops", "--webhook-timeout", "6"]) assert(configured.includes(arg));
assert(!configured.includes("--outfile"));
fields.baseline.value = "";
fields.format.value = "table";
context.syncForm();
assert(!context.buildArgs().some(a => a.startsWith("--webhook") || a === "--report-name"));
fields.command.value = "scan";
context.syncForm();
assert.equal(fields.verbose.checked, false);
assert.equal(fields["cve-timeout"].value, "");
assert.equal(fields.webhook.value, "");
context.showOutcome({state:"threshold_met", exit_code:3, notification:"failed"});
assert(fields.outcome.textContent.includes("Notification failed"));

// Workload controls only contribute when applicable, regardless of retained field values.
fields.workers.value = "1";
context.syncForm();
assert.equal(fields.workload.hidden, false);
assert.deepEqual([...context.buildArgs()].slice(-2), ["--workers","1"]);
fields.workers.value = "2";
assert.throws(() => context.buildArgs(), /workers/);
fields["reset-workload"].onclick();
assert(!context.buildArgs().includes("--workers"));
fields.command.value = "tags";
fields.vendor.value = "auto";
fields.config.value = fields.scope.value = "";
context.syncForm();
assert.deepEqual([...context.buildArgs()], ["192.0.2.1","--vendor","auto"]);
assert(fields["max-value-tags"].disabled);
assert(!fields["no-blocks"].disabled);
fields.timeout.value = "1.25";
fields.values.checked = true;
fields["no-blocks"].checked = true;
fields["max-value-tags"].value = "15";
context.syncForm();
assert.deepEqual([...context.buildArgs()].slice(-6),
  ["--values","--max-value-tags","15","--no-blocks","--timeout","1.25"]);
fields.vendor.value = "siemens";
context.syncForm();
assert(fields.values.disabled && fields["max-value-tags"].disabled);
assert(!context.buildArgs().includes("--values"));
assert(!context.buildArgs().includes("--max-value-tags"));
assert(context.buildArgs().includes("--no-blocks"));
fields.vendor.value = "rockwell";
context.syncForm();
assert(!context.buildArgs().includes("--no-blocks"));
assert(context.buildArgs().includes("--max-value-tags"));
for (const value of ["-1","0","1.5","201","NaN"]) {
  fields["max-value-tags"].value = value;
  assert.throws(() => context.buildArgs(), /max-value-tags/);
}
fields.values.checked = false;
context.syncForm();
for (const value of ["-1","0","Infinity","3.1"]) {
  fields.timeout.value = value;
  assert.throws(() => context.buildArgs(), /timeout/);
}
fields["reset-workload"].onclick();
assert(!context.buildArgs().includes("--timeout"));
assert.equal(fields["max-value-tags"].value,"");
assert(!fields["no-blocks"].checked);

// The local review panel follows submitted fields and never displays notes or destinations.
fields["review-settings"] = new Element("div");
fields["job-form"].querySelector = () => null;
fields["run-review"].open = true;
fields.command.value = "assets";
fields["asset-action"].value = "retire";
fields.note.value = "sensitive note";
context.syncForm();
const preview = () => [...fields["review-settings"].walk()].map(e => e.textContent).join(" ");
assert(fields.workload.hidden);
assert(preview().includes("retire") && preview().includes("Provided"));
assert(!preview().includes("sensitive note"));
fields.command.value = "drift";
context.syncForm();
fields.webhook.value = "sensitive name";
fields["webhook-timeout"].value = "1.5";
context.syncForm();
assert(preview().includes("1.5") && !preview().includes("sensitive name"));
fields.webhook.value = "";
context.syncForm();
assert(!preview().includes("1.5"));
fields["run-review"].open = false;
