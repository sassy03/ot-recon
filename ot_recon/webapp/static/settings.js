// Keep drafts, site identifiers and credentials out of browser storage.
(() => {
  const editor = $("site-editor");
  const message = text => { $("site-message").textContent = text; };
  const post = (path, body) => api("/api/settings/" + path, {method:"POST", body:JSON.stringify(body)});
  let current = null;
  let restoration = null;
  let ready = false;
  let dirty = false;
  let visualDirty = false;
  let generation = 0;
  let listGeneration = 0;
  let original = {};
  const policy = {
    zones: ["Zone", "IPv4 networks"],
    conduits: ["From", "To", "Ports"],
    segmentation_exceptions: ["Finding ID", "Ticket", "Approved by", "Start", "End"]
  };
  const fields = [
    ["scope", "allowed", "allowed", "networks"], ["scope", "exclude", "exclude", "networks"],
    ["scope", "max_addresses", "max", "number"], ["output", "format", "format"],
    ["output", "outfile", "filename"], ["output", "keep_snapshots", "keep", "number"],
    ["cve", "live_lookup", "live", "boolean"], ["cve", "cache_ttl_days", "ttl", "number"],
    ["cve", "request_timeout", "timeout", "number"]
  ];
  const list = text => text ? text.split(",").map(v => v.trim()) : [];
  const discard = () => !dirty || confirm("Discard the unsaved configuration draft?");
  const siteKey = item => item.id + "/" + item.revision;

  function invalidate() {
    generation++;
    dirty = true;
    restoration = null;
    $("site-save").disabled = $("site-use").disabled = $("site-export").disabled = true;
    $("site-preview").hidden = $("site-effective").hidden = true;
    message("Unsaved changes. Validate to review the draft.");
  }

  function mode(raw) {
    $("visual-panel").hidden = raw;
    $("yaml-panel").hidden = !raw;
    $("yaml-tab").setAttribute("aria-pressed", String(raw));
    $("visual-tab").setAttribute("aria-pressed", String(!raw));
  }

  function numbers() {
    const text = $("site-yaml").value;
    const count = text.split("\n").length;
    const highlight = $("yaml-highlight");
    highlight.replaceChildren();
    let start = 0;
    // Paint only text nodes, even for untrusted imports.
    for (const match of text.matchAll(/(?:^|\s)#[^\n]*|^[ \-]*[\w.]+:|\b(?:true|false|null|\d+)\b/gm)) {
      highlight.append(text.slice(start, match.index), element("span", match[0],
        match[0].includes("#") ? "comment" : match[0].endsWith(":") ? "key" : "literal"));
      start = match.index + match[0].length;
    }
    highlight.append(text.slice(start) + "\n");
    $("line-numbers").textContent = Array.from({length:count}, (_, i) => i + 1).join("\n");
    $("line-numbers").scrollTop = $("site-yaml").scrollTop;
  }

  function addRow(section, values = []) {
    const row = element("div", undefined, "policy-row");
    policy[section].forEach((title, i) => {
      const label = element("label", title);
      const input = element("input");
      input.value = values[i] ?? "";
      label.append(input);
      row.append(label);
    });
    row.append(buttons({Remove: () => {
      row.remove();
      $("override-" + section).checked = true;
      visualDirty = true;
      invalidate();
    }}));
    $("rows-" + section).append(row);
  }

  function fill(data) {
    original = data;
    for (const [section, field, id] of fields) {
      const value = data[section]?.[field];
      $("edit-" + id).value = Array.isArray(value) ? value.join(", ") : String(value ?? "");
    }
    $("policy-rows").replaceChildren();
    for (const section of Object.keys(policy)) {
      const label = element("label", "Override " + section.replaceAll("_", " "), "policy-switch");
      const check = element("input");
      check.id = "override-" + section;
      check.type = "checkbox";
      check.checked = section in data;
      label.prepend(check);
      const rows = element("div");
      rows.id = "rows-" + section;
      $("policy-rows").append(label, rows, buttons({"Add row": () => {
        check.checked = true;
        addRow(section);
        visualDirty = true;
        invalidate();
      }}));
      rows.oninput = () => { check.checked = true; };
    }
    for (const [name, nets] of Object.entries(data.zones || {})) addRow("zones", [name, nets]);
    for (const r of data.conduits || []) addRow("conduits", [r.from, r.to, r.ports]);
    for (const r of data.segmentation_exceptions || []) {
      addRow("segmentation_exceptions", [r.finding_id, r.ticket, r.approved_by, r.start, r.end]);
    }
    visualDirty = false;
  }

  function structured() {
    const draft = {};
    for (const [section, key, id, type] of fields) {
      const value = val("edit-" + id);
      if (!value && original[section]?.[key] !== null) continue;
      draft[section] ||= {};
      draft[section][key] = !value ? null : type === "number" ? Number(value)
        : type === "boolean" ? value === "true" : type === "networks" ? list(value) : value;
    }
    for (const section of Object.keys(policy)) {
      if (!$("override-" + section).checked) continue;
      draft[section] = section === "zones" ? Object.create(null) : [];
      for (const row of $("rows-" + section).children) {
        const [a,b,c,d,e] = [...row.querySelectorAll("input")].map(i => i.value.trim());
        if (section === "zones") {
          if (!a || a in draft.zones) throw new Error("Enter a unique zone name.");
          draft.zones[a] = list(b);
        } else if (section === "conduits") {
          draft.conduits.push({from:a, to:b, ports:list(c).map(Number)});
        } else {
          draft.segmentation_exceptions.push({finding_id:a, ticket:b, approved_by:c, start:d, end:e});
        }
      }
    }
    return draft;
  }

  function displayDiff(text) {
    const box = $("site-diff");
    box.replaceChildren();
    for (const line of text.split("\n")) {
      const color = line.startsWith("+") ? "added" : line.startsWith("-") ? "removed" : "";
      box.append(element("span", line + "\n", color));
    }
  }

  async function preview(raw = $("visual-panel").hidden) {
    const ticket = ++generation;
    $("site-save").disabled = true;
    const body = {site:current?.site, yaml:$("site-yaml").value};
    if (restoration) body.restore = restoration;
    else if (visualDirty) body.structured = structured();
    const view = await post("preview", body);
    if (ticket !== generation) return;
    $("site-yaml").value = view.yaml;
    numbers();
    fill(view.overrides);
    mode(raw);
    const rename = current && val("site-name") !== current.name;
    const nameChange = rename ? "- " + current.name + "\n+ " + val("site-name") + "\n" : "";
    displayDiff(nameChange + (view.changes || "No YAML changes."));
    $("site-preview").hidden = $("site-effective").hidden = false;
    $("effective-table").replaceChildren();
    table("Effective settings", ["Setting", "Value", "Source"], view.fields,
      r => [r.field, typeof r.value === "object" && r.value !== null ? details("View", r.value) : String(r.value),
        r.source], $("effective-table"));
    $("credential").textContent = "NVD credential source: " + view.credential;
    $("site-save").disabled = !!current && !dirty;
    $("site-save").textContent = restoration ? "Restore as new revision" : "Save revision";
    $("site-use").disabled = !current || dirty;
    $("site-export").disabled = false;
    message(restoration ? "Review revision " + restoration + " before restoring." : "Valid configuration. Review the changes below.");
  }

  function historyTable(rows) {
    const box = $("revision-table");
    box.replaceChildren();
    if (!rows.length) return box.append(element("p", "No revisions yet."));
    table("Revisions", ["Revision", "Name", "When", "Operator", "Reason", "Action"], rows,
      r => [r.id, r.name, r.stamp, r.operator, r.reason + (r.restored ? " (from " + r.restored + ")" : ""),
        r.id === current.revision ? "Loaded" : buttons({Review: run(async () => {
          if (!discard()) return;
          invalidate();
          visualDirty = false;
          restoration = r.id;
          $("site-name").value = current.name;
          $("site-reason").value = "";
          await preview(true);
          $("site-preview").open = true;
          $("site-preview").scrollIntoView();
        })})], box);
  }

  async function load(record, text = "{}\n", name = "") {
    invalidate();
    current = record;
    dirty = !record && (text !== "{}\n" || !!name);
    $("site-name").value = record?.name || name;
    $("site-yaml").value = record?.yaml ?? text;
    $("site-reason").value = "";
    $("site-list").value = String(record?.site || "");
    $("site-version").textContent = record ? record.name + " / revision " + record.revision : "New site override";
    historyTable(record?.history || []);
    mode(true);
    numbers();
    visualDirty = false;
    await preview(false);
  }

  async function refresh() {
    const ticket = ++listGeneration;
    const {sites} = await api("/api/settings/sites");
    if (ticket !== listGeneration) return;
    const selected = val("managed-site");
    $("site-list").replaceChildren();
    $("managed-site").replaceChildren();
    option($("site-list"), "", "New configuration");
    option($("managed-site"), "", "Base or file");
    for (const row of sites) {
      const label = row.name + " / r" + row.revision;
      option($("site-list"), row.id, label);
      option($("managed-site"), siteKey(row), label);
    }
    if (selected && !sites.some(row => siteKey(row) === selected)) {
      option($("managed-site"), selected, "Outdated revision - reselect");
    }
    $("managed-site").value = selected;
    $("site-list").value = String(current?.site || "");
    syncForm();
  }

  function run(action) {
    return async () => {
      if (editor.inert) return;
      editor.inert = true;
      try { await action(); }
      catch (err) { message(err.message); }
      finally { editor.inert = false; }
    };
  }

  $("site-open").onclick = run(async () => {
    if (!discard()) return;
    const id = val("site-list");
    await load(id ? await api("/api/settings/sites/" + id) : null);
  });
  $("site-new").onclick = run(async () => { if (discard()) await load(null); });
  $("site-copy").onclick = run(async () => {
    await preview();
    await load(null, $("site-yaml").value, val("site-name") + " copy");
  });
  $("site-import").onclick = () => $("site-file").click();
  $("site-file").onchange = run(async () => {
    const file = $("site-file").files[0];
    $("site-file").value = "";
    if (!file || !discard()) return;
    if (file.size > 131072) throw new Error("YAML exceeds 128 KiB.");
    const text = new TextDecoder("utf-8", {fatal:true}).decode(await file.arrayBuffer());
    await load(null, text, file.name.replace(/\.ya?ml$/i, ""));
  });
  $("site-export").onclick = () => {
    const link = element("a");
    link.download = (val("site-name") || "site") + ".yaml";
    link.href = URL.createObjectURL(new Blob([$("site-yaml").value], {type:"application/yaml"}));
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
  $("site-name").oninput = invalidate;
  $("site-yaml").oninput = () => { invalidate(); numbers(); };
  $("site-yaml").onscroll = () => {
    $("line-numbers").scrollTop = $("yaml-highlight").scrollTop = $("site-yaml").scrollTop;
    $("yaml-highlight").scrollLeft = $("site-yaml").scrollLeft;
  };
  $("visual-panel").oninput = () => { visualDirty = true; invalidate(); };
  $("site-check").onclick = run(() => preview());
  $("visual-tab").onclick = run(() => preview(false));
  $("yaml-tab").onclick = run(() => preview(true));
  $("site-save").onclick = run(async () => {
    const body = {site:current?.site, expected:current?.revision, name:val("site-name"),
      reason:val("site-reason"), yaml:$("site-yaml").value, restore:restoration};
    const saved = await post("sites", body);
    await load(saved);
    await refresh();
    message("Saved " + saved.name + " / revision " + saved.revision + ".");
  });
  $("site-use").onclick = () => {
    closeRunPreview();
    $("managed-site").value = current.site + "/" + current.revision;
    if (!val("managed-site")) return message("Reload the site before using it.");
    if (!["scan", "passive", "tags"].includes(val("command"))) $("command").value = "passive";
    syncForm();
    navigate("workflows");
    $("managed-site").focus();
  };
  $("site-diagnostics").ontoggle = async () => {
    if (!$("site-diagnostics").open) return;
    try {
      const d = await api("/api/settings/diagnostics");
      $("nvd-status").textContent = [
        d.cache_present ? d.cache_entries + " cache entries" : "No cache file",
        d.last_cached && "Latest cached success " + d.last_cached + " (" + Math.floor(d.age_seconds / 60) + " min ago)",
        d.snapshot || "No live-enabled snapshot in the last 10 files", d.summary,
        d.failure && "Recorded failure: " + d.failure
      ].filter(Boolean).join(" / ");
    } catch (err) { $("nvd-status").textContent = err.message; }
  };
  window.addEventListener("beforeunload", e => {
    if (dirty) { e.preventDefault(); e.returnValue = true; }
  });
  const runPanel = $("managed-preview");
  let runRequest = 0;
  function closeRunPreview() {
    runRequest++;
    runPanel.open = false;
  }
  $("job-form").addEventListener("input", closeRunPreview);
  $("job-form").addEventListener("change", closeRunPreview);
  runPanel.ontoggle = async () => {
    if (!runPanel.open || runPanel.hidden) return;
    const ticket = ++runRequest;
    const box = $("run-settings");
    box.replaceChildren(element("p", "Checking selected revision..."));
    try {
      const [site, revision] = val("managed-site").split("/").map(Number);
      const saved = await api("/api/settings/sites/" + site);
      if (saved.revision !== revision) throw new Error("Revision changed. Refresh and reselect the site.");
      const view = await post("preview", {yaml:saved.yaml});
      if (ticket !== runRequest) return;
      const command = val("command");
      const overrides = {};
      if (command !== "tags") {
        if (val("format")) overrides["output.format"] = val("format");
        if (val("format") !== "table" && val("outfile")) overrides["output.outfile"] = val("outfile");
        if (!$("report-name").disabled && val("report-name")) overrides["output.outfile"] = val("report-name") + " (output folder)";
        if (val("cve-timeout")) overrides["cve.request_timeout"] = Number(val("cve-timeout"));
        if (val("nvd")) overrides["cve.live_lookup"] = val("nvd") === "refresh" ? "On, refresh" : true;
      }
      if (command === "scan" && val("profile")) {
        overrides["scan.profile"] = val("profile") === "custom" ? val("custom-profile") : val("profile");
      }
      if (command === "scan" && val("workers")) overrides["fingerprint.workers"] = Number(val("workers"));
      const rows = view.fields.filter(r => {
        const section = r.field.split(".")[0];
        if (command === "tags") return ["scope", "audit"].includes(section);
        if (command === "passive") return r.field === "scope.allowed" ||
          ["output", "cve", "zones", "conduits", "segmentation_exceptions"].includes(section);
        return section !== "poc";
      });
      if (command === "tags") {
        for (const id of ["timeout", "max-value-tags", "no-blocks"]) {
          const control = $(id);
          if (control.disabled) continue;
          const value = id === "no-blocks" ? control.checked : val(id);
          if (value) overrides["tags." + id] = value;
        }
      }
      for (const field of Object.keys(overrides)) {
        if (!rows.some(r => r.field === field)) rows.push({field});
      }
      box.replaceChildren(element("p", saved.name + " / revision " + revision));
      if (command !== "passive" && val("scope")) box.append(element("p", "Additional scope restriction: " + val("scope")));
      if (command === "scan" && val("exclude")) box.append(element("p", "Additional exclusions: " + val("exclude")));
      if (!$("webhook").disabled && val("webhook")) {
        box.append(element("p", "Drift destination: " + val("webhook") + " / " + (val("webhook-timeout") || "5") + " seconds"));
      }
      if (command !== "tags" && $("no-history").checked) box.append(element("p", "Snapshot storage disabled for this run."));
      table("Run settings", ["Setting", "Value", "Source"], rows, r => {
        const value = overrides[r.field] ?? r.value;
        return [r.field, typeof value === "object" && value !== null ? details("View", value) : String(value),
          r.field in overrides ? "Run" : r.source];
      }, box);
    } catch (err) {
      if (ticket === runRequest) box.replaceChildren(element("p", err.message));
    }
  };

  function init() {
    if (page === "settings" && !ready) {
      run(async () => {
        await refresh();
        await load(null);
        ready = true;
      })();
    } else if (page === "workflows") refresh().catch(e => { $("jobs-message").textContent = e.message; });
  }
  window.addEventListener("hashchange", init);
  init();
})();
