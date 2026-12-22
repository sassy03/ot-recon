// Run the real form script with a minimal DOM built from the shipped markup.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const read = name => fs.readFileSync(__dirname + "/../ot_recon/webapp/static/" + name, "utf8");
const fields = Object.fromEntries([...read("index.html").matchAll(/id="([^"]+)"/g)]
  .map(([, id]) => [id, {value: "", addEventListener() {}}]));
fields.command.value = "history";
fields["history-action"].value = "list";
const context = {document: {getElementById: id => fields[id]}, URLSearchParams, location: {search: ""}};
vm.runInNewContext(read("app.js"), context);
assert.deepEqual([...context.buildArgs()], ["--limit", "20"]);
fields["history-action"].value = "migrate";
context.syncForm();
assert.equal(fields["limit-row"].hidden, true);
assert.equal(fields.migrate.required, true);
assert.equal(fields["migration-out"].required, true);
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
