// Snapshot playback only. All inputs are untrusted, projected evidence.
function renderPlayback(root, data) {
  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text != null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  }
  function button(text, fn) {
    const node = el("button",text);
    node.type = "button";
    node.onclick = fn;
    return node;
  }
  const frames = data.frames;
  const labels = {newly_observed:"Newly observed",not_observed:"Not observed",
    count_changed:"Packet count changed",unchanged:"Same count"};
  const box = el("div",null,"topo playback");
  const controls = el("div",null,"topo-tools");
  const stamp = el("p",null,"topo-name");
  stamp.setAttribute("role","status");
  const comparison = el("div");
  const graph = el("div");
  let current = frames.length-1, timer = null;
  const prev = button("Previous frame",()=>seek(current-1));
  const next = button("Next frame",()=>seek(current+1));
  const play = button("Play",()=>{
    if (timer !== null) return pause();
    if (current === frames.length-1) seek(0);
    play.textContent = "Pause";
    schedule();
  });
  const slider = el("input");
  slider.type = "range";
  slider.min = 0;
  slider.max = frames.length-1;
  slider.setAttribute("aria-label","Playback frame");
  slider.oninput = ()=>seek(Number(slider.value));
  const speed = el("select");
  speed.setAttribute("aria-label","Time per frame");
  for (const n of [1,3,5,10]) {
    const opt = el("option",n+" s / frame");
    opt.value = n;
    speed.append(opt);
  }
  speed.value = "3";
  speed.onchange = ()=>{ if (timer !== null) { clearTimeout(timer); schedule(); } };
  controls.append(prev,play,next,slider,speed);
  box.append(controls,stamp,el("p",data.caution,"comm-note"));
  if (data.skipped) box.append(el("p",data.skipped+" unreadable, duplicate or tied candidates skipped.","topo-warning"));
  box.append(comparison);
  root.replaceChildren(box,graph);
  function pause() {
    clearTimeout(timer);
    timer = null;
    play.textContent = "Play";
  }
  function schedule() {
    timer = setTimeout(()=>{
      if (!box.isConnected || box.closest("[hidden]") || document.hidden) return pause();
      show(current+1);
      if (current === frames.length-1) pause();
      else schedule();
    },Number(speed.value)*1000);
  }
  function seek(i, row) {
    pause();
    show(i,row);
  }
  function show(i, row) {
    current = i;
    const frame = frames[i], diff = frame.comparison;
    prev.disabled = i === 0;
    next.disabled = i === frames.length-1;
    slider.value = i;
    stamp.textContent = "Frame "+(i+1)+" / "+frames.length+" · "+frame.snapshot+
      " · "+frame.clock+" "+(frame.time || "")+(frame.first_seen ? " · start "+frame.first_seen : "");
    comparison.replaceChildren();
    if (!diff) {
      comparison.append(el("p","First observation in this sequence."));
    } else {
      comparison.append(el("h3","Compared with "+frames[i-1].snapshot+" · "+diff.status));
      for (const reason of diff.limitations) comparison.append(el("p",reason,"topo-warning"));
      if (diff.policy) policyReview(i,diff.policy);
      if (diff.counts) changes(i,diff);
    }
    renderTopology(graph,frame,row);
  }
  function policyReview(i,policy) {
    if (["withheld","unavailable"].includes(policy.status)) {
      comparison.append(el("p","Policy comparison "+policy.status+". Review each recording separately.","topo-warning"));
      return;
    }
    const section = el("details");
    const changed = policy.status === "policy_changed";
    section.append(el("summary",(changed ? "Policy changed" : "Same policy")+" · "+
      policy.newly_recorded.length+" new violation IDs · "+policy.continuing+" continuing · "+
      policy.not_recorded.length+" no longer recorded · "+policy.severity_changes.length+" severity changes · "+
      policy.exception_changes.length+" exception changes"));
    if (changed) section.append(el("p","Declaration changes can alter findings even when packet counts stay the same."));
    if (policy.changed_zones.length) section.append(el("p","Changed zones · "+policy.changed_zones.join(", ")));
    for (const [label,items] of [["Added",policy.added],["Removed",policy.removed]])
      for (const rule of items) section.append(el("p",label+" · "+rule.from+" → "+rule.to+" · "+
        (rule.ports.length ? rule.ports.join(", ") : "All ports")));
    section.append(el("p","Select an observation to inspect its recorded decision. Missing violation IDs do not establish remediation."));
    for (const [label,n,indices] of [["New violation",i,policy.newly_recorded],
      ["Earlier violation",i-1,policy.not_recorded],["Severity changed",i,policy.severity_changes],
      ["Exception changed",i,policy.exception_changes]]) {
      if (!indices.length) continue;
      const list = el("div",null,"topo-tools");
      const add = button("More findings",showRows);
      let start = 0;
      function showRows() {
        add.remove();
        for (const index of indices.slice(start,start+20)) {
          const r = frames[n].communications.flows[index];
          list.append(button(label+" · "+r.src+" → "+r.dst+" · "+r.port+"/"+r.transport,()=>{
            seek(n,index);
            graph.scrollIntoView({block:"nearest"});
          }));
        }
        start += 20;
        if (start < indices.length) list.append(add);
      }
      showRows();
      section.append(list);
    }
    comparison.append(section);
  }
  function changes(i,diff) {
    const cards = el("div",null,"comm-labels");
    for (const [kind,label] of Object.entries(labels)) {
      const item = el("div",label);
      item.append(el("strong",diff.counts[kind]));
      cards.append(item);
    }
    comparison.append(cards);
    if (!diff.changes.length) return;
    const filter = el("select");
    filter.setAttribute("aria-label","Change category");
    for (const key of ["","newly_observed","not_observed","count_changed"]) {
      const option = el("option",labels[key] || "All changes");
      option.value = key;
      filter.append(option);
    }
    const search = el("input");
    search.type = "search";
    search.placeholder = "Address or port";
    search.setAttribute("aria-label","Search changes");
    const toolbar = el("div",null,"topo-tools");
    const list = el("div",null,"comm-scroll");
    const label = el("span");
    const previous = button("Earlier rows",()=>{offset-=10; paint();});
    const more = button("More rows",()=>{offset+=10; paint();});
    toolbar.append(filter,search,label,previous,more);
    comparison.append(toolbar,list,el("p","Dashed arrows include newly observed services. Select a packet count to inspect its frame. "+
      "A dash in the table means no matching observation.","comm-note"));
    let offset = 0, matching = [];
    const source = change => change.after == null ? frames[i-1].communications.flows[change.before]
      : frames[i].communications.flows[change.after];
    function update() {
      offset = 0;
      const query = search.value.toLowerCase().trim();
      matching = diff.changes.filter(change=>{
        const r = source(change);
        return (!filter.value || change.kind === filter.value) &&
          (r.src+" "+r.dst+" "+r.port+"/"+r.transport).toLowerCase().includes(query);
      });
      paint();
    }
    function paint() {
      const table = el("table");
      const head = table.createTHead().insertRow();
      for (const title of ["Observation","Source","Destination","Service","Earlier packets","Later packets"])
        head.append(el("th",title));
      const body = table.createTBody();
      for (const change of matching.slice(offset,offset+10)) {
        const r = source(change), tr = body.insertRow();
        for (const text of [labels[change.kind],r.src,r.dst,r.port+"/"+r.transport])
          tr.insertCell().textContent = text;
        for (const [frame,index] of [[i-1,change.before],[i,change.after]]) {
          const td = tr.insertCell();
          if (index == null) td.textContent = "—";
          else td.append(button(frames[frame].communications.flows[index].packets,()=>{
            seek(frame,index);
            graph.scrollIntoView({block:"nearest"});
          }));
        }
      }
      list.replaceChildren(table);
      label.textContent = matching.length ? (offset+1)+"–"+Math.min(offset+10,matching.length)+" / "+matching.length : "No matches";
      previous.disabled = offset === 0;
      more.disabled = offset+10 >= matching.length;
    }
    filter.onchange = search.oninput = update;
    update();
  }
  seek(current);
}
