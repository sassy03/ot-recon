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
  $, val:id => $(id).value, location:{hash:""}, window:{addEventListener() {}},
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
  let resume;
  const api = context.api;
  context.api = () => new Promise(resolve => { resume = resolve; });
  const pending = context.loadInventory();
  context.api = api;
  await context.loadInventory();
  resume({hosts:[]});
  await pending;
  assert.equal(find("explore-result","tbody")[0].children.length, 2);
  context.navigate("reports");
  $("prepare-report").onclick();
  assert.equal(prepared.args.snapshot, "files/2.json");
  await find("report-table","button").find(b => b.textContent === "Download").onclick();
  assert.equal(download.url, "/api/dashboard/report?name=sample%20one.html");
  assert.equal(download.options.headers["X-OT-Token"], "test");
  assert(anchor.clicked);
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
test().catch(err => { console.error(err); process.exitCode = 1; });
