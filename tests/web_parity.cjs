// Exercise every workflow and action without submitting a job. Python reparses these cases.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const read = file => fs.readFileSync(__dirname + "/../ot_recon/webapp/static/" + file, "utf8");
const html = read("index.html");
const controls = Object.fromEntries([...html.matchAll(/id="([^"]+)"/g)].map(([, id]) =>
  [id, {value:"", addEventListener(){}, selectedOptions:[{textContent:"action"}]}]));
for (const [, row, id] of html.matchAll(/<label id="([^"]+)"[^>]*>[^<]*<(?:input|select)[^>]*? id="([^"]+)"/g)) {
  controls[row].querySelectorAll = () => [controls[id]];
}
function choices(id) {
  const select = html.split('<select id="' + id + '">')[1].split("</select>")[0];
  return [...select.matchAll(/<option(?: value="([^"]+)")?[^>]*>([^<]*)/g)].map(m => m[1] || m[2]);
}
const ctx = {document: {addEventListener() {}, getElementById:id => controls[id]}, URLSearchParams, location:{search:""}};
controls.command.value = "scan";
vm.runInNewContext(read("commands.js"), ctx);
vm.runInNewContext(read("app.js"), ctx);
const spec = vm.runInNewContext("COMMAND_FIELDS", ctx);
assert.deepEqual(choices("command").sort(), Object.keys(spec).sort());
const cases = [];
for (const [command, fields] of Object.entries(spec)) {
  const seen = new Set();
  for (const f of fields) {
    assert(controls[f.id], command + " missing " + f.id);
    if (f.choices && !["format","threshold"].includes(f.id)) {
      assert.deepEqual(choices(f.id).sort(), [...f.choices].sort());
    }
  }
  const action = fields.find(f => !f.flag && f.choices);
  for (const name of action?.choices || [null]) {
    for (const alternate of command === "history" ? [false, true, "communications", "topology", "playback"] : [false, true]) {
      controls.command.value = command;
      if (action) controls[action.id].value = name;
      controls["history-action"].value = typeof alternate === "string" ? alternate : alternate ? "migrate" : "list";
      ctx.syncForm();
      for (const f of fields) {
        if (f === action) continue;
        controls[f.id].checked = true;
        controls[f.id].value = f.choices?.at(-1) || String(f.workload?.min ?? 4);
        if (f.id === "vendor" && alternate) controls.vendor.value = "rockwell";
      }
      controls["report-name"].value = alternate ? "sample" : "";
      controls.nvd.value = alternate ? "refresh" : "live";
      controls["dry-run"].checked = alternate;
      controls.nodiff.checked = alternate;
      controls.state.value = alternate ? "accepted" : "planned";
      controls["asset-format"].value = "cmdb";
      ctx.syncForm();
      const args = [...ctx.buildArgs()];
      if (action) assert.equal(args[0], name);
      const flags = args.filter(a => a.startsWith("--")).map(a => a.split("=")[0]);
      for (const flag of flags) {
        const field = fields.find(f => f.flag === flag);
        assert(field && !controls[field.id].disabled, command + " sent hidden option " + flag);
        seen.add(flag);
      }
      cases.push({command, args});
    }
  }
  assert.deepEqual([...seen].sort(), [...fields].filter(f => f.flag).map(f => f.flag).sort(), command);
}
process.stdout.write(JSON.stringify(cases));
