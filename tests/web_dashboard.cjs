// Exercise the shipped dashboard against synthetic, offline history.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const read = file => fs.readFileSync(__dirname + "/../ot_recon/webapp/static/" + file, "utf8");
const html = read("index.html");
class Item {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.style = {};
    this.value = "";
  }
  get options() { return this.children; }
  set id(value) { fields[value] = this; }
  prepend(item) { this.children.unshift(item); }
  addEventListener() {}
  scrollIntoView() {}
  append(...items) {
    if (!this.children.length && items[0]?.tag === "option") this.value = items[0].value;
    this.children.push(...items);
  }
  replaceChildren(...items) { this.children = []; this.value = ""; this.append(...items); }
  child(tag) { const item = new Item(tag); this.append(item); return item; }
  createTHead() { return this.child("thead"); }
  createTBody() { return this.child("tbody"); }
  insertRow() { return this.child("tr"); }
  insertCell() { return this.child("td"); }
  setAttribute(key, value) { this[key] = value; }
  removeAttribute(key) { delete this[key]; }
  querySelectorAll() { return this.children; }
  focus() {}
  click() { this.clicked = true; }
  *walk() {
    yield this;
    for (const child of this.children) if (child instanceof Item) yield* child.walk();
  }
}
const ids = [...html.matchAll(/id="([^"]+)"/g)].map(m => m[1]);
assert.equal(new Set(ids).size, ids.length);
const fields = Object.fromEntries(ids.map(id => [id, new Item(id)]));
const $ = id => fields[id];
for (const [, hash, title] of html.split('</nav>')[0].matchAll(/href="(#[^"]+)">([^<]+)/g)) {
  $("sidebar").append(Object.assign(new Item("a"), {hash, textContent:title}));
}
for (const [, id, content] of html.matchAll(/<select id="(pref-[^"]+)">([\s\S]*?)<\/select>/g)) {
  for (const [, value, title] of content.matchAll(/<option(?: value="([^"]+)")?>([^<]+)/g)) {
    $(id).append(Object.assign(new Item("option"), {value:value || title}));
  }
}
const sample = {total:3, skipped:["bad.json"], reports:[{name:"sample one.html", modified:"2026-01-01", bytes:10}],
  snapshots:[2,1].map(n => ({name:n+".json", path:"files/"+n+".json", timestamp:String(n),
    hosts:n, high:1, mode:"passive", target:"<img>"}))};
let data = sample, saved, download, anchor, prepared;
const context = {
  $, clearTimeout() {}, val:id => $(id).value, location:{hash:""}, window:{addEventListener() {}},
  document:{documentElement:{classList:{toggle() {}}},createElement:tag => {
    const el = new Item(tag);
    if (tag === "a") anchor = el;
    return el;
  }},
  localStorage:{getItem:() => '{"page":"invalid","rows":"25"}', setItem:(k,v) => saved = JSON.parse(v)},
  token:"test", URL:{createObjectURL:() => "blob:test",revokeObjectURL() {}}, setTimeout:fn => fn(),
  fetch:async (url, options) => { download = {url, options}; return {ok:true, blob:async () => ({})}; },
  api:async url => url.includes("/inventory?") ? {hosts:[{ip:"<img>", risk_severity:"High"},{ip:"2"}]} : data
};
vm.runInNewContext(read("workspace.js"), context);
context.prepare = (command,args) => { prepared = {command,args}; };
vm.runInNewContext(read("registry.js"), context);
vm.runInNewContext(read("governance.js"), context);
vm.runInNewContext(read("job-center.js"), context);
vm.runInNewContext(read("quality.js"), context);
vm.runInNewContext(read("findings.js"), context);
vm.runInNewContext(read("monitor.js"), context);
vm.runInNewContext(read("topology.js"), context);
vm.runInNewContext(read("dashboard.js"), context);
const find = (id, tag) => [...$(id).walk()].filter(el => el.tag === tag);
async function test() {
  await context.loadDashboard();
  assert.equal($("overview").hidden, false);
  assert.equal($("pref-rows").value, "25");
  assert.equal(find("metrics","strong")[0].textContent, "2");
  assert($("dashboard-status").textContent.includes("bad.json"));
  context.navigate("trends");
  assert.equal(find("chart","button")[0].children[0].textContent, "1");
  find("trend-table","button").find(b => b.textContent === "Compare").onclick();
  assert.equal(prepared.args.from, "files/1.json");
  assert.equal(prepared.args.to, "files/2.json");
  find("chart","button")[0].onclick();
  await context.loadInventory();
  assert.equal($("explore-source").value, "1.json");
  $("severity").value = "High";
  $("severity").onchange();
  assert.equal(find("explore-result","tbody")[0].children.length, 1);
  assert.equal(find("explore-result","img").length, 0);
  const evidence = new Item("div");
  context.communicationTable({packets:1, flows:[{src:"<img>", dst:"192.0.2.2", port:502, transport:"tcp",
    section:0, interface:1, packets:1, timed_packets:0, first_seen:null, last_seen:null}]}, evidence);
  const row = [...evidence.walk()].find(el => el.tag === "td");
  assert.equal(row.children[0], "<img>");
  assert.equal([...evidence.walk()].some(el => el.tag === "img"), false);
  let resume;
  const api = context.api;
  context.api = () => new Promise(resolve => { resume = resolve; });
  const pending = context.loadInventory();
  context.api = api;
  await context.loadInventory();
  resume({hosts:[]});
  await pending;
  assert.equal(find("explore-result","tbody")[0].children.length, 2);
  await qualityTest();
  await findingTest();
  await registryTest();
  await governanceTest();
  await centerTest();
  context.navigate("reports");
  await context.loadArtifacts();
  $("report-format").value = "pdf";
  $("prepare-report").onclick();
  assert.equal(prepared.args.format, "pdf");
  assert.equal(prepared.args.snapshot, "files/2.json");
  await find("report-table","button").find(b => b.textContent === "Download").onclick();
  assert.equal(download.url, "/api/dashboard/report?name=sample%20one.html");
  assert.equal(download.options.headers["X-OT-Token"], "test");
  assert(anchor.clicked);
  let request;
  const artifact = {name:"<test>.csv", format:"csv", version:"1", status:"unchecked",
    archived:false, bytes:35, site:"North", source_path:"history/source.json"};
  context.api = async (url, options) => {
    assert.equal(url, "/api/artifacts");
    if (options) {
      request = JSON.parse(options.body);
      return {status:"verified"};
    }
    return {artifacts:[artifact, {...artifact, archived:true}]};
  };
  await context.loadArtifacts();
  const action = name => find("report-table","button").find(b => b.textContent === name);
  assert.equal(find("report-table","summary")[0].textContent, artifact.name);
  assert.equal(find("report-table","tbody")[0].children.length, 1);
  const query = find("report-table","input")[0];
  query.value = "other";
  query.oninput();
  assert(!action("Download"));
  query.value = "north";
  query.oninput();
  await action("Download").onclick();
  assert.equal(download.url, "/api/artifacts/download?name=%3Ctest%3E.csv&version=1");
  action("Regenerate").onclick();
  assert.equal(prepared.args.snapshot, artifact.source_path);
  context.prompt = () => "a".repeat(64);
  await action("Verify").onclick();
  assert.equal(request.expected, "a".repeat(64));
  assert.equal(request.version, "1");
  assert($("download-status").textContent.includes("verified"));
  $("artifact-format").value = "zip";
  $("artifact-format").onchange();
  assert(!action("Download"));
  $("artifact-format").value = "";
  $("artifact-collection").value = "archived";
  $("artifact-collection").onchange();
  assert(action("Restore"));
  context.api = api;
  context.navigate("settings");
  $("pref-theme").value = "light";
  $("preferences").onsubmit({preventDefault() {}});
  assert.deepEqual(saved, {theme:"light", page:"overview", limit:"30", rows:"25"});
  $("defaults").onclick();
  assert.equal(saved.rows,"50");
  data = {total:0, snapshots:[], skipped:[], reports:[]};
  context.navigate("overview");
  await context.loadDashboard();
  assert($("prepare-report").disabled);
  assert.equal(find("metrics","strong")[0].textContent, "-");
}
async function centerTest() {
  const api = context.api, timeout = context.setTimeout;
  const prior = {id:"3",command:"history",created:1,started:2,finished:3,status:"done",
    outcome:{state:"completed"},artifacts:[],result_available:true,restored:true};
  const interrupted = {...prior,id:"4",status:"failed",outcome:{state:"interrupted"},result_available:false};
  const active = {id:"5",command:"demo",status:"running",artifacts:[],created:4,
    progress:{stage:"write",label:"<img>",done:3,total:4}};
  let request, followed, delay;
  context.setTimeout = (fn,ms) => { delay = ms; return 1; };
  context.clearTimeout = () => {};
  context.api = async (url, opts) => {
    if (opts) {
      request = [url,opts.method];
      active.cancel_requested = true;
      return {};
    }
    assert.equal(url,"/api/jobs");
    return {jobs:[prior,interrupted,active]};
  };
  context.navigate("job-center");
  await context.loadJobCenter();
  const button = (id,name) => find("center-"+id,"button").find(b => b.textContent === name);
  assert.equal(delay,1500);
  assert.equal(find("center-active","progress")[0].value,3);
  assert.equal(find("center-active","img").length,0);
  assert.equal(find("center-history","tbody")[0].children.length,2);
  $("center-filter").value = "interrupted";
  $("center-filter").onchange();
  assert(!button("history","Open result"));
  assert(button("history","Open record"));
  context.confirm = () => false;
  await button("active","Cancel").onclick();
  assert(!request);
  context.confirm = () => true;
  await button("active","Cancel").onclick();
  assert.deepEqual(request,["/api/jobs/5/cancel","POST"]);
  assert(!button("active","Cancel"));
  context.currentJobId = null;
  context.resetJob = id => { followed = id; };
  context.showError = err => { throw err; };
  context.poll = async () => {};
  button("active","Follow").onclick();
  assert.equal(followed,"5");
  assert.equal($("workflows").hidden,false);
  context.api = api;
  context.setTimeout = timeout;
}

async function governanceTest() {
  const api = context.api;
  const {windowOnDay} = context;
  const day = "2026-06-02";
  const window = {id:8, start:"2026-06-01T09:00:00+00:00", end:day+"T00:00:00+00:00"};
  assert(!windowOnDay(window,day));
  assert(windowOnDay({...window,end:day+"T00:00:00.000000001+00:00"},day));
  const event = {event_id:"e1", summary:"<img>", ip:"test", maintenance:"inside"};
  const comparison = {host_changes:{test:{firmware_change:["01","02"]}},
    reviewed_drift:{review:{pending:1,acknowledged:1},events:[event,{...event,event_id:"e2",acknowledgement:{}}]}};
  const state = {name:"line", history:[], approval:{source:"old.json"}, windows:[window]};
  const finding = {asset:"ASSET-000001", detail:{finding:"<img>"}, finding:"abc", observation:9,
    last_observed:2, owner:"ops", state:"accepted", expiring:true};
  const button = (id,name) => find("gov-"+id,"button").find(b => b.textContent === name);
  let stale;
  context.api = async url => {
    if (url === "/api/registry") return {sites:[{site:"west"}]};
    if (url.endsWith("/reviews")) return {baselines:[state]};
    if (url.endsWith("?name=line")) return state;
    if (url.endsWith("snapshot=2.json")) return {...state,comparison};
    if (url.endsWith("snapshot=1.json")) return new Promise(resolve => { stale = resolve; });
    assert.equal(url,"/api/governance/remediation?site=west");
    return {findings:[finding,{...finding,owner:"qa",expiring:false,verification_supported:true}],
      journal:[],unassessed:[]};
  };
  await context.loadGovernance(sample.snapshots);
  button("calendar","Cancel").onclick();
  assert.equal(prepared.args["window-id"],8);
  const snapshot = $("gov-snapshot");
  snapshot.value = "1.json";
  const delayed = snapshot.onchange();
  snapshot.value = "2.json";
  await snapshot.onchange();
  stale(state);
  await delayed;
  assert.equal(find("gov-comparison","img").length,0);
  button("comparison","Acknowledge").onclick();
  assert.equal(prepared.args.event,"e1");
  assert.equal(prepared.args.snapshot,"files/2.json");
  const queue = find("gov-comparison","select")[0];
  queue.value = "ack";
  queue.onchange();
  button("comparison","Reopen").onclick();
  assert.equal(prepared.args.action,"reopen");
  assert.equal(prepared.args.event,"e2");
  button("risks","Verify").onclick();
  assert.equal(prepared.args.state,"verified");
  assert.equal(prepared.args.observation,9);
  assert.equal(prepared.args.site,"west");
  $("gov-filter").value = "expiring";
  $("gov-filter").onchange();
  assert(!button("risks","Verify"));
  button("risks","Accept").onclick();
  assert.equal(prepared.args.owner,"ops");
  assert.equal(prepared.args.until,"");
  $("gov-owner").value = "qa";
  $("gov-owner").onchange();
  assert(!button("risks","Assign"));
  context.api = api;
}

async function findingTest() {
  const api = context.api;
  const row = {ip:"192.0.2.2", asset:"ASSET-000001", site:"a", snapshot:"1.json", occurrences:1,
    observation:3, finding:"F", revision:"version", technical:{id:"occ", state:"reopened", history:[],
      carry:{token:"review-basis"}}, detail:{finding:"<img>", severity:"High", cve:"CVE-EXAMPLE"},
    applicability_confidence:"conflicting", applicability_lines:["Conflicting evidence: firmware"],
    advisory_quality:"Source limitations", advisory_lines:["NVD record <img>"],
    completeness:"unknown", work_state:"planned", acceptance_state:"none", present:true, history:[]};
  let submitted;
  context.api = async (url, opts) => {
    if (opts) { submitted = JSON.parse(opts.body); return {}; }
    if (url === "/api/registry") return {sites:[{site:"a"}]};
    return {rows:[row], warnings:[]};
  };
  $("finding-site").value = "a";
  context.navigate("findings");
  await context.loadFindings();
  assert.equal(find("finding-results","img").length, 0);
  assert.equal(find("finding-results","strong")[0].textContent, "<img>");
  const action = title => find("finding-results","button").find(b => b.textContent === title).onclick();
  assert(find("finding-filters","option").some(o => o.textContent === "Source limitations"));
  assert(find("finding-filters","option").some(o => o.textContent === "conflicting"));
  action("Review");
  assert(find("finding-context","p").some(p => p.textContent === "Conflicting evidence: firmware"));
  assert(find("finding-context","p").some(p => p.textContent === "NVD record <img>"));
  assert.equal(find("finding-context","img").length, 0);
  $("finding-note").value = "checked";
  $("finding-choice").value = "confirmed";
  await $("finding-edit").onsubmit({preventDefault() {}});
  assert.equal(submitted.id, "occ");
  assert.equal(submitted.basis, "review-basis");
  action("Manage");
  assert(!$("finding-choice").options.some(o => o.value === "verified"));
  $("finding-note").value = "work order";
  $("finding-owner").value = "Maintenance";
  $("finding-choice").value = "planned";
  $("finding-choice").onchange();
  $("finding-date").value = "2027-01-01T00:00Z";
  await $("finding-edit").onsubmit({preventDefault() {}});
  assert.equal(submitted.revision, "version");
  assert.equal(submitted.due, "2027-01-01T00:00Z");
  const severity = find("finding-filters","select")[1];
  severity.value = "Low";
  severity.onchange();
  assert.equal(find("finding-results","tbody")[0].children.length, 0);
  context.api = api;
}

async function qualityTest() {
  const api = context.api;
  const matrix = {}, attributes = {};
  for (const field of ["vendor", "model", "firmware", "serial_number", "mac"]) {
    matrix[field] = {observed:1, missing:1, inferred:0, recorded:0, conflict:0};
    attributes[field] = {state:"observed", value:"<img>", evidence:[]};
  }
  const host = {ip:"a", attributes, checks:[], gaps:[], conflicts:{}, coverage:"full", reviews:[], review_complete:true};
  const missing = Object.fromEntries(Object.keys(attributes).map(f => [f, {state:"missing", evidence:[]}]));
  const result = {matrix, coverage:{full:1, partial:0, limited:0, "n/a":0, unknown:1},
    scan_coverage_recorded:false, incomplete_reviews:1, pending:1, conflicted_hosts:0, notes:[], gaps:["<img>"],
    assets:[host, {...host, ip:"b", attributes:missing, coverage:"unknown", review_complete:false,
      reviews:[{finding:"<img>", severity:"High", reason:"Check"}]}]};
  let resume;
  context.api = () => new Promise(resolve => { resume = resolve; });
  context.navigate("quality");
  $("quality-source").value = "1.json";
  context.api = async url => {
    assert.equal(url, "/api/dashboard/quality?name=1.json");
    return result;
  };
  await $("quality-source").onchange();
  resume({...result, assets:[]});
  await Promise.resolve();
  assert.equal($("quality-body").hidden, false);
  assert.equal(find("quality-hosts","tbody")[0].children.length, 2);
  find("quality-matrix","button").find(b => b["aria-label"] === "Firmware / missing / 1").onclick();
  assert.equal(find("quality-hosts","tbody")[0].children.length, 1);
  assert.equal(find("quality-queue","tbody")[0].children.length, 1);
  assert.equal(find("quality-queue","img").length, 0);
  const finding = {ip:"a", id:"key", host:0, index:0, finding:"<img>", state:"pending", history:[]};
  context.api = async () => ({...result, findings:[finding]});
  await context.loadQuality();
  const review = () => find("quality-queue","button").find(b => b.textContent.includes("eview")).onclick();
  review();
  const submit = () => $("decision-form").onsubmit({preventDefault() {}});
  await submit();
  assert($("decision-error").textContent.includes("rationale"));
  $("decision-state").value = "confirmed";
  $("decision-note").value = "  <img>  ";
  context.api = async () => { throw Error("stale"); };
  await submit();
  assert.equal($("decision-error").textContent, "stale");
  assert.equal($("decision-save").disabled, false);
  context.api = async (url, options) => {
    assert.equal(url, "/api/dashboard/quality/dispositions?name=1.json");
    assert.equal(options.method, "POST");
    assert.deepEqual(JSON.parse(options.body), {id:"key", state:"confirmed", note:"<img>", revision:0});
    return {state:"confirmed", note:"<img>", revision:1, operator:"local", recorded:"today"};
  };
  await submit();
  assert.equal($("decision-form").hidden, true);
  assert.equal(find("quality-queue","tbody").length, 0);
  $("decision-filter").value = "closed";
  $("decision-filter").onchange();
  review();
  assert.equal(find("decision-context","img").length, 0);
  assert(find("decision-state","option").some(o => o.value === "reopened"));
  $("decision-state").value = "reopened";
  $("decision-note").value = "check again";
  context.api = async (url, options) => {
    assert.equal(JSON.parse(options.body).revision, 1);
    return {state:"reopened", revision:2};
  };
  await submit();
  assert($("decision-status").textContent.includes("1 open"));
  const source = {snapshot:"first.json", note:"<img>", operator:"local", state:"confirmed"};
  const carried = {...finding, history:[], state:"confirmed", carry:{source, reasons:[], token:"basis1"}};
  const changed = {...carried, id:"different", state:"reopened",
    carry:{source, reasons:["Changed firmware"], token:"basis2"}};
  context.api = async () => ({...result, findings:[carried, changed]});
  await context.loadQuality();
  assert.equal(find("quality-queue","tbody")[0].children.length, 1);
  review();
  assert(find("decision-context","li").some(e => e.textContent === "Changed firmware"));
  assert.equal(find("decision-context","img").length, 0);
  $("decision-cancel").onclick();
  $("decision-filter").value = "carried";
  $("decision-filter").onchange();
  review();
  assert(find("decision-context","p").some(e => e.textContent.includes("first.json")));
  assert(find("decision-state","option").some(o => o.value === "reopened"));
  $("decision-state").value = "reopened";
  $("decision-note").value = "request evidence";
  context.api = async (url, options) => {
    const payload = JSON.parse(options.body);
    assert.equal(payload.basis, "basis1");
    assert.equal(payload.revision, 0);
    return {state:"reopened", revision:1};
  };
  await submit();
  assert.equal(carried.carry, undefined);
  assert($("decision-status").textContent.includes("2 open"));
  context.api = async () => { throw Error("gone"); };
  await context.loadQuality();
  assert.equal($("quality-body").hidden, true);
  assert($("quality-status").textContent.includes("gone"));
  context.api = api;
  context.navigate("explorer");
  await context.loadInventory();
}

async function registryTest() {
  const api = context.api;
  const id = "ASSET-000004";
  const row = {observation:12, ip:"<img>", candidates:[id], events:[{kind:"observed"}],
    evidence:{firmware:"01", protocol_evidence:{s7:{}}, component_inventory:{
      version:1, unresolved:["CPU model"], items:[{kind:"service",id:"br.sdm",
      fields:{name:"<img>"}, conflicts:{}, sources:[]}]}}};
  const data = {site:"a", assets:[{id, status:"retired", protocols:["s7"]}], pending:[row], conflicts:[row]};
  const detail = {site:"a", id, latest:row, timeline:[row,{...row, observation:15}], journal:[],
    register:{observation:15, findings:[{detail:{finding:"<img>"}, finding:"key", last_observed:12}]}};
  const button = (name, parent="registry-detail") => find(parent,"button").find(b => b.textContent === name);
  const view = name => { $("registry-view").value = name; $("registry-view").onchange(); };
  let stale;
  context.api = async url => {
    if (url === "/api/registry") return {sites:[{site:"a", runs:2},{site:"b", runs:1}]};
    if (url === "/api/registry?site=b") return {...data, site:"b", assets:[], conflicts:[], pending:[]};
    if (url.endsWith("&id=" + id)) return stale ? new Promise(resolve => { stale = resolve; }) : detail;
    assert.equal(url, "/api/registry?site=a");
    return data;
  };
  await $("show-registry").onclick();
  view("active");
  assert(!button("Inspect","registry-list"));
  view("retired");
  await button("Inspect","registry-list").onclick();
  assert(find("registry-detail","span").some(el => el.textContent?.includes("Asset 360")));
  button("PDF dossier").onclick();
  assert.equal(prepared.args["dossier-format"], "pdf");
  assert.equal(prepared.args["asset-action"], "dossier");
  button("Owner & references").onclick();
  assert.equal(prepared.args["asset-action"], "profile");
  assert.equal(prepared.args.observation,12);
  for (const title of ["Coverage","Changes","Communication","Overview"]) button(title).onclick();
  button("Components").onclick();
  assert.equal(find("registry-detail","tbody")[0].children.length,2);
  assert(!find("registry-detail","img").length);
  assert(find("registry-detail","p")[0].textContent.includes("CPU model"));
  for (const title of ["Observed protocols","Firmware history","Evidence provenance","Operator decisions",
                       "Lifecycle timeline","Identity","Risk register"]) button(title).onclick();
  assert(!find("registry-detail","img").length);
  button("Decide").onclick();
  assert.equal(prepared.args.observation,15);
  assert.equal(prepared.args.finding,"key");
  assert.equal(prepared.args["asset-id"],id);
  view("conflicts");
  button("Review","registry-list").onclick();
  const picker = find("registry-detail","select")[0];
  assert(button("Associate").disabled);
  picker.value = id;
  picker.onchange();
  button("Associate").onclick();
  assert.equal(prepared.args["asset-action"],"confirm");
  assert.equal(prepared.args.observation,12);
  assert.equal(prepared.args.site,"a");
  view("pending");
  button("Review","registry-list").onclick();
  button("Create separate asset").onclick();
  assert.equal(prepared.args["asset-id"],"");
  view("all");
  stale = true;
  const pending = button("Inspect","registry-list").onclick();
  $("registry-site").value = "b";
  await $("registry-site").onchange();
  stale(detail);
  await pending;
  assert(!$("registry-detail").children.length);
  context.api = api;
  await $("show-snapshot").onclick();
}
async function settingsTest() {
  context.navigate("settings");
  let record;
  context.syncForm = () => {};
  context.confirm = () => true;
  context.api = async (url, opts = {}) => {
    const body = JSON.parse(opts.body || "{}");
    if (url.endsWith("/preview")) return {
      yaml:body.restore ? "{}" : body.structured ? JSON.stringify(body.structured) : body.yaml,
      fields:[], overrides:body.structured || {}, credential:"Absent", changes:"draft"
    };
    if (url.endsWith("/sites") && opts.method === "POST") {
      const id = (record?.revision || 0) + 1;
      record = {site:1, name:body.name, revision:id, yaml:body.yaml,
        history:[{id, name:body.name, reason:body.reason}, ...(record?.history || [])]};
      return record;
    }
    if (url.endsWith("/sites/1")) return record;
    return {sites:record ? [{id:1, name:record.name, revision:record.revision}] : []};
  };
  vm.runInNewContext(read("settings.js"), context);
  await new Promise(resolve => setImmediate(resolve));
  $("site-name").value = "Line 1";
  $("site-name").oninput();
  $("edit-format").value = "html";
  $("visual-panel").oninput();
  assert($("site-save").disabled);
  await $("site-check").onclick();
  assert.equal($("site-save").disabled, false);
  $("site-reason").value = "First";
  await $("site-save").onclick();
  assert.equal(JSON.parse(record.yaml).output.format, "html");
  await $("yaml-tab").onclick();
  $("site-yaml").value = "# <script>\n{}";
  $("site-yaml").oninput();
  assert.equal(find("yaml-highlight", "script").length, 0);
  await $("site-check").onclick();
  $("site-reason").value = "Reset";
  await $("site-save").onclick();
  assert.equal(record.revision, 2);
  await find("revision-table","button").find(b => b.textContent === "Review").onclick();
  assert.equal($("site-save").textContent, "Restore as new revision");
  $("site-reason").value = "Restore";
  await $("site-save").onclick();
  $("site-use").onclick();
  assert.equal($("managed-site").value, "1/3");
  assert.equal($("workflows").hidden, false);
  $("command").value = "scan";
  $("workers").value = "1";
  $("managed-preview").open = true;
  $("managed-preview").hidden = false;
  await $("managed-preview").ontoggle();
  assert(find("run-settings", "p")[0].textContent.includes("revision 3"));
  const settingsCells = () => find("run-settings","td").flatMap(cell => cell.children);
  assert(settingsCells().includes("fingerprint.workers"));
  $("command").value = "tags";
  $("timeout").value = "1.25";
  $("max-value-tags").disabled = true;
  $("no-blocks").checked = true;
  await $("managed-preview").ontoggle();
  assert(settingsCells().includes("tags.timeout"));
  assert(settingsCells().includes("tags.no-blocks"));
  assert(!settingsCells().includes("tags.max-value-tags"));
  assert(!settingsCells().includes("fingerprint.workers"));
}

async function topologyTest() {
  const row = {section:0, interface:0, src:"a", dst:"b", port:502, transport:"tcp", packets:3};
  const pairs = context.topologyPairs([row, {...row,port:102}, {...row,src:"b",dst:"a"},
    {...row,section:1}, {...row,interface:1}, {...row,dst:"a"}]);
  assert.equal(pairs.length,5);
  assert.equal(pairs[0].packets,6);
  assert.equal(pairs[0].rows.length,2);
  const timed = {...row,timed_packets:2};
  const traffic = context.communicationStats(context.topologyPairs([
    timed, {...timed, transport:"udp"}, {...timed, src:"b", dst:"a"}, {...timed,dst:"a"}
  ]));
  assert.equal(traffic.packets,12);
  assert.equal(traffic.timed,8);
  assert.equal(traffic.sources[0][1],9);
  assert.equal(traffic.destinations[0][1],6);
  assert.equal(traffic.cells.get("a").get("b").packets,6);
  assert.equal(traffic.cells.get("b").get("a").packets,3);
  assert.equal(traffic.cells.get("a").get("a").packets,3);
  assert.equal(traffic.cells.get("b").has("b"),false);
  assert.deepEqual(JSON.parse(JSON.stringify(traffic.services)), [
    {key:"502/tcp",packets:9,timed:6,directions:3},
    {key:"502/udp",packets:3,timed:2,directions:1}
  ]);
  const many = Array.from({length:120}, (_,i)=>({...timed,src:"s"+i,dst:"d"+i}));
  const large = context.communicationStats(context.topologyPairs(many));
  assert.equal(large.packets,360);
  assert.equal(large.services[0].directions,120);
  assert.equal(large.cells.get("s119").size,1);
  assert.equal(context.communicationStats([]).packets,0);
  const box = new Item("div");
  context.renderTopology(box,{snapshot:"legacy",communications:null});
  assert.match(box.children[0].children[1].textContent,/unavailable/);
  context.renderTopology(box,{snapshot:"empty",communications:{flows:[]},warnings:[]});
  assert.match(box.children[0].children[1].textContent,/No packets/);
}

async function playbackTest() {
  const root = new Item("div");
  const row = {src:"a",dst:"b",port:102,transport:"tcp",packets:7};
  const frames = [{snapshot:"prior", communications:{flows:[row]}},
    {snapshot:"latest", communications:{flows:[]}, comparison:{status:"limited", limitations:["partial"],
      counts:{newly_observed:0,not_observed:1,count_changed:0,unchanged:0},
      changes:[{before:0,after:null,kind:"not_observed"}]}}];
  let scheduled, selected;
  const view = {document:context.document, setTimeout:fn=>{ scheduled=fn; return 1; },
    clearTimeout:()=>{ scheduled=null; }, renderTopology:(box,data,index)=>{selected=[data.snapshot,index];}};
  vm.runInNewContext(read("playback.js"),view);
  view.renderPlayback(root,{frames,caution:"Coverage matters"});
  root.children[0].isConnected = true;
  root.children[0].closest = () => null;
  const findButton = name => [...root.walk()].find(el=>el.tag==="button" && el.textContent===name);
  assert.deepEqual(selected,["latest",undefined]);
  findButton("7").onclick();
  assert.deepEqual(selected,["prior",0]);
  findButton("Play").onclick();
  assert.equal(typeof scheduled,"function");
  findButton("Pause").onclick();
  assert.equal(scheduled,null);
  findButton("Play").onclick();
  scheduled();
  assert.deepEqual(selected,["latest",undefined]);
  assert.equal(scheduled,null);
}

async function monitorTest() {
  const calls = [];
  context.setTimeout = () => 1;
  context.api = async (url, options) => {
    calls.push([url, options]);
    if (url.endsWith("/interfaces")) return {interfaces:["Ethernet 2"]};
    if (url.endsWith("/monitor")) return {state:"idle"};
    return {id:"one", interface:"Ethernet 2", count:1, resets:0, interval:1, duration:10,
      state:url.endsWith("/stop") ? "stopped" : "running",
      totals:{bytes_recv:500, bytes_sent:0, packets_recv:2, packets_sent:0, errin:0, errout:0, dropin:0, dropout:0},
      samples:[{rx_bps:4000, tx_bps:0, rx_pps:2, tx_pps:0}]};
  };
  await context.monitorPage(true);
  assert.equal($("live-start").disabled, true);
  $("live-interface").value = "Ethernet 2";
  $("live-interface").onchange();
  $("live-interval").value = "1";
  $("live-duration").value = "10";
  await $("live-form").onsubmit({preventDefault() {}});
  assert.deepEqual(JSON.parse(calls.at(-1)[1].body), {interface:"Ethernet 2", interval:1, duration:10});
  assert.equal(find("live-cards","strong")[0].textContent, "4.00 kb/s");
  assert.equal($("live-stop").disabled, false);
  await $("live-stop").onclick();
  assert.equal(JSON.parse(calls.at(-1)[1].body).id, "one");
  assert.equal($("live-stop").disabled, true);
  assert.equal($("live-save").disabled, false);
}

test().then(settingsTest).then(topologyTest).then(playbackTest).then(monitorTest).catch(err => { console.error(err); process.exitCode = 1; });
