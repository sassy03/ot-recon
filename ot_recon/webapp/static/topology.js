// Standalone as well as embedded. No remote assets, storage or network calls.
function topologyPairs(rows) {
  const pairs = new Map();
  for (const row of rows) {
    const key = JSON.stringify([row.section, row.interface, row.src, row.dst]);
    if (!pairs.has(key)) pairs.set(key, {src:row.src, dst:row.dst, rows:[], packets:0});
    const pair = pairs.get(key);
    pair.packets += row.packets;
    pair.rows.push(row);
  }
  return [...pairs.values()].sort((a,b) => b.packets - a.packets || a.src.localeCompare(b.src) ||
    a.dst.localeCompare(b.dst));
}

// Input is a single section/interface after the shared service and address filters.
function communicationStats(pairs) {
  const sources = new Map(), destinations = new Map(), services = new Map(), cells = new Map();
  let packets = 0, timed = 0;
  for (const pair of pairs) {
    if (!cells.has(pair.src)) cells.set(pair.src, new Map());
    cells.get(pair.src).set(pair.dst, pair);
    sources.set(pair.src, (sources.get(pair.src) || 0) + pair.packets);
    destinations.set(pair.dst, (destinations.get(pair.dst) || 0) + pair.packets);
    packets += pair.packets;
    for (const row of pair.rows) {
      const key = row.port + "/" + row.transport;
      if (!services.has(key)) services.set(key, {key, packets:0, timed:0, directions:0});
      const item = services.get(key);
      item.packets += row.packets;
      item.timed += row.timed_packets;
      item.directions++;
      timed += row.timed_packets;
    }
  }
  const order = entries => [...entries].sort(([a,x],[b,y]) => y-x || a.localeCompare(b));
  return {sources:order(sources), destinations:order(destinations), cells, packets, timed,
    services:[...services.values()].sort((a,b) => b.packets-a.packets || a.key.localeCompare(b.key))};
}

function renderTopology(root, data, selectedRow) {
  function html(tag, text, cls) {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  }
  function svg(tag, attrs, text) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [key,value] of Object.entries(attrs)) node.setAttribute(key, value);
    if (text != null) node.textContent = text;
    return node;
  }
  function button(label, fn) {
    const item = html("button", label);
    item.type = "button";
    item.onclick = fn;
    return item;
  }
  const box = html("div", null, "topo");
  root.replaceChildren(box);
  box.append(html("p",data.snapshot,"topo-name"));
  const evidence = data.communications;
  if (!evidence) {
    box.append(html("p","Communication evidence unavailable. Choose a recorded passive assessment."));
    return;
  }
  for (const warning of data.warnings) box.append(html("p", warning, "topo-warning"));
  if (!evidence.flows.length) {
    box.append(html("p","No packets met the service destination selection in this recording."));
    if (data.protocol_hosts) protocolSummary(box);
    return;
  }
  const context = r => r.section == null ? "Unknown" : r.section + " / " + r.interface;
  const service = r => r.port + "/" + r.transport;
  const controls = html("div",null,"topo-controls");
  function field(label, input) {
    const wrapper = html("label",label);
    wrapper.append(input);
    controls.append(wrapper);
    return input;
  }
  function select(label, values) {
    const input = field(label, html("select"));
    for (const value of values) {
      const item = html("option",value);
      item.value = value;
      input.append(item);
    }
    input.onchange = resetPage;
    return input;
  }
  const fresh = new Set((data.comparison?.changes || []).filter(c=>c.kind === "newly_observed")
    .map(c=>evidence.flows[c.after]));
  const scopes = new Map();
  for (const row of evidence.flows) {
    const key = context(row);
    if (!scopes.has(key)) scopes.set(key, []);
    scopes.get(key).push(row);
  }
  const scope = select("Section / interface", scopes.keys());
  const port = select("Destination service", ["All services"]);
  const query = field("Find address", html("input"));
  query.type = "search";
  query.placeholder = "Source or destination";
  query.oninput = resetPage;
  let focus = "", index = 0, pairs = [], shown = [], width, height, view, drag;
  const perPage = 16;
  const stats = html("p",null,"topo-stats");
  stats.setAttribute("role","status");
  const stage = html("div",null,"topo-stage");
  const canvas = svg("svg", {class:"topo-map",role:"group","aria-label":"Directional communications"});
  const panel = html("div",null,"topo-panel");
  const tools = html("div",null,"topo-tools");
  const caption = html("span");
  const back = button("Previous", () => { index--; draw(); });
  const more = button("Next", () => { index++; draw(); });
  const clear = button("Reset filters", () => { port.selectedIndex = 0; query.value = ""; resetPage(); });
  controls.append(clear);
  tools.append(button("Zoom in", () => zoom(0.8)),button("Zoom out", () => zoom(1.25)),
    button("Fit", fit),button("Reset layout",draw),caption,back,more);
  const legend = html("div",null,"topo-legend");
  for (const text of ["Inventory match","Address only","Packet direction"]) legend.append(html("span",text));
  stage.append(canvas,panel);
  let mode = "Map", sourceStart = 0, destStart = 0, serviceStart = 0, summary, mapStats;
  const tabs = html("div",null,"comm-tabs");
  tabs.setAttribute("role","group");
  tabs.setAttribute("aria-label","Communication views");
  for (const name of ["Map","Matrix","Protocols"]) tabs.append(button(name,()=>{
    if (mode !== name) { mode = name; display(); }
  }));
  const map = html("div"), analysis = html("div",null,"comm-analysis");
  box.append(tabs, controls, stats, map, analysis);
  map.append(tools,stage,legend,html("p",
    "One capture interface at a time. Drag nodes to arrange, drag the background to pan, or select an address or arrow for evidence. " +
    "Arrows show selected packet directions. They do not prove protocol identity, session success or physical links."));
  function protocolSummary(parent) {
    parent.append(html("h3","Protocol labels · whole snapshot"));
    if (!data.protocol_hosts) {
      parent.append(html("p","Protocol host counts were not recorded."));
      return;
    }
    const counts = Object.entries(data.protocol_hosts).sort(([a,x],[b,y]) => y-x || a.localeCompare(b));
    const strip = html("div",null,"comm-labels");
    for (const [label,n] of counts) {
      const item = html("div",label);
      item.append(html("strong",n.toLocaleString() + (n === 1 ? " host" : " hosts")));
      strip.append(item);
    }
    if (!counts.length) strip.append(html("p","No passive protocol labels recorded."));
    parent.append(strip,html("p","These host counts span all interfaces and are independent of the filters. " +
      "A host can have several labels. The recording does not bind these labels to individual directions.","comm-note"));
  }
  function grid(title, columns) {
    const wrap = html("div",null,"comm-scroll");
    const table = html("table");
    table.setAttribute("aria-label",title);
    const row = table.createTHead().insertRow();
    for (const name of columns) {
      const cell = html("th",name);
      cell.scope = "col";
      row.append(cell);
    }
    wrap.append(table);
    return [wrap,table.createTBody()];
  }
  function pager(name,items,size,offset,change) {
    const group = html("div",null,"comm-page");
    const prev = button("‹",()=>change(offset-size));
    const next = button("›",()=>change(offset+size));
    prev.setAttribute("aria-label","Previous "+name);
    next.setAttribute("aria-label","Next "+name);
    prev.disabled = !offset;
    next.disabled = offset+size >= items.length;
    group.append(prev, html("span",name+" "+(offset+1)+"–"+Math.min(offset+size,items.length)+" of "+items.length),next);
    return group;
  }
  function matrix(summary) {
    const {sources,destinations,cells} = summary;
    const nav = html("div",null,"comm-pages");
    nav.append(pager("sources",sources,10,sourceStart,n=>{ sourceStart=n; display(); }),
      pager("destinations",destinations,6,destStart,n=>{ destStart=n; display(); }));
    const columns = destinations.slice(destStart,destStart+6);
    const visible = sources.slice(sourceStart,sourceStart+10);
    if (!visible.some(([src]) => columns.some(([dst]) => cells.get(src).has(dst)))) {
      const first = cells.get(visible[0][0]).keys().next().value;
      const offset = Math.floor(destinations.findIndex(([ip])=>ip===first)/6)*6;
      nav.append(button("Show a matching destination",()=>{ destStart=offset; display(); }));
    }
    const [wrap,body] = grid("Packet counts by source and destination",
      ["Source ↓ / Destination →",...columns.map(([ip])=>ip),"All destinations"]);
    const detail = html("div",null,"comm-detail");
    detail.append(html("p","Select a packet count to inspect its service rows."));
    let previous;
    function selectPair(pair,cell) {
      previous?.setAttribute("aria-pressed","false");
      previous = cell;
      cell.setAttribute("aria-pressed","true");
      const [list,rows] = grid("Selected service evidence",["Destination service","Packets","Timed","First UTC","Last UTC"]);
      for (const r of pair.rows) {
        const tr = rows.insertRow();
        for (const value of [service(r),r.packets,r.timed_packets,r.first_seen ?? "Untimed",r.last_seen ?? "Untimed"])
          tr.insertCell().textContent = value;
      }
      const actions = html("div",null,"comm-pages");
      actions.append(html("strong",pair.src+" → "+pair.dst),
        button("Show on map",()=>{
          index = Math.floor(pairs.indexOf(pair)/perPage);
          mode = "Map";
          display(pair);
        }));
      detail.replaceChildren(actions,list);
      detail.scrollIntoView({block:"nearest"});
    }
    for (const [src,sum] of visible) {
      const tr = body.insertRow();
      const label = html("th",src);
      label.scope = "row";
      tr.append(label);
      for (const [dst] of columns) {
        const td = tr.insertCell();
        const pair = cells.get(src).get(dst);
        if (!pair) { td.textContent = "—"; continue; }
        const cell = button(pair.packets.toLocaleString(),()=>selectPair(pair,cell));
        cell.setAttribute("aria-label",src+" to "+dst+", "+pair.packets+" packets");
        cell.setAttribute("aria-pressed","false");
        cell.style.setProperty("--heat",Math.round(9+46*Math.sqrt(pair.packets/pairs[0].packets))+"%");
        cell.className = "comm-cell";
        td.append(cell);
      }
      tr.insertCell().textContent = sum.toLocaleString();
    }
    const totals = body.insertRow();
    totals.append(html("th","All sources"));
    for (const number of [...columns.map(([,n])=>n),summary.packets])
      totals.insertCell().textContent = number.toLocaleString();
    analysis.append(nav,wrap,html("p","Darker or brighter shading indicates more packets. A dash means no matching row. " +
      "Totals include all filtered pages. Rows and columns are ordered independently by volume.","comm-note"), detail);
  }
  function protocols(summary) {
    const {services,packets,timed} = summary;
    if (services.length) {
      analysis.append(html("h3","Destination services · filtered recording"),
        html("p",timed.toLocaleString()+" timed packets · "+(packets-timed).toLocaleString()+" untimed. "+
          "Select a service to open its matrix. A destination port alone cannot confirm an application protocol.","comm-note"));
      const [wrap,body] = grid("Service statistics",["Port / transport","Directions","Packets","Packet share","Timed","Untimed"]);
      for (const item of services.slice(serviceStart,serviceStart+20)) {
        const tr = body.insertRow();
        tr.insertCell().append(button(item.key,()=>{
          port.value = item.key;
          mode = "Matrix";
          filter();
        }));
        tr.insertCell().textContent = item.directions;
        tr.insertCell().textContent = item.packets.toLocaleString();
        const bar = html("meter");
        bar.max = packets;
        bar.value = item.packets;
        bar.setAttribute("aria-label",item.key+" packet share");
        tr.insertCell().append(bar, " "+(100*item.packets/packets).toFixed(1)+"%");
        tr.insertCell().textContent = item.timed.toLocaleString();
        tr.insertCell().textContent = (item.packets-item.timed).toLocaleString();
      }
      if (services.length > 20)
        analysis.append(pager("services",services,20,serviceStart,n=>{ serviceStart=n; display(); }));
      analysis.append(wrap);
    }
    protocolSummary(analysis);
  }
  function display(selected) {
    for (const tab of tabs.children) tab.setAttribute("aria-pressed",String(tab.textContent === mode));
    map.hidden = mode !== "Map";
    analysis.hidden = !map.hidden;
    analysis.replaceChildren();
    if (!map.hidden) {
      if (mapStats && !selected) stats.textContent = mapStats;
      else draw(selected);
      return;
    }
    summary ??= communicationStats(pairs);
    stats.textContent = (focus ? "Focused on "+focus+" · " : "")+pairs.length+" directions · "+
      summary.packets.toLocaleString()+" of "+evidence.packets.toLocaleString()+" recorded packets · "+
      summary.sources.length+" sources · "+summary.destinations.length+" destinations";
    if (!pairs.length) analysis.append(html("p","No matching directions. Try resetting filters."));
    if (mode === "Protocols") protocols(summary);
    else if (pairs.length) matrix(summary);
  }
  function resetPage() {
    focus = "";
    filter();
  }
  function filter() {
    const text = query.value.trim().toLowerCase();
    const rows = scopes.get(scope.value).filter(r =>
      (!port.selectedIndex || service(r) === port.value) &&
      (!focus || r.src === focus || r.dst === focus) &&
      (!text || r.src.toLowerCase().includes(text) || r.dst.toLowerCase().includes(text)));
    pairs = topologyPairs(rows);
    summary = mapStats = null;
    index = sourceStart = destStart = serviceStart = 0;
    display();
  }
  scope.onchange = () => {
    port.replaceChildren();
    for (const value of ["All services", ...new Set(scopes.get(scope.value).map(service))]) {
      const opt = html("option",value);
      opt.value = value;
      port.append(opt);
    }
    query.value = "";
    resetPage();
  };
  function updateView() {
    canvas.setAttribute("viewBox",view.join(" "));
  }
  let positions = [];
  function fit() {
    const x = Math.min(0,...positions.map(n=>n.x-165));
    const y = Math.min(0,...positions.map(n=>n.y-85));
    view = [x,y,Math.max(width,...positions.map(n=>n.x+165))-x,
      Math.max(height,...positions.map(n=>n.y+85))-y];
    updateView();
  }
  function zoom(scale) {
    const [x,y,w,h] = view;
    if (w*scale < width/12 || w*scale > width*3) return;
    view = [x+w*(1-scale)/2,y+h*(1-scale)/2,w*scale,h*scale];
    updateView();
  }
  function point(e) {
    const p = canvas.createSVGPoint();
    p.x = e.clientX;
    p.y = e.clientY;
    return p.matrixTransform(canvas.getScreenCTM().inverse());
  }
  function begin(e,node,move) {
    if (e.button !== 0) return;
    const p = point(e);
    drag = {id:e.pointerId,p,move,node,x:node?.x,y:node?.y,origin:view.slice(),moved:false};
    e.currentTarget.setPointerCapture(e.pointerId);
    e.stopPropagation();
  }
  canvas.onpointerdown = e => begin(e);
  canvas.onpointermove = e => {
    if (!drag || drag.ended || e.pointerId !== drag.id) return;
    const p = point(e);
    const dx = p.x-drag.p.x, dy = p.y-drag.p.y;
    if (!drag.moved && Math.abs(dx)+Math.abs(dy)<3) return;
    drag.moved = true;
    if (drag.node) {
      drag.node.x = drag.x+dx;
      drag.node.y = drag.y+dy;
      drag.move();
    } else {
      view[0] -= dx;
      view[1] -= dy;
      updateView();
    }
  };
  canvas.onpointerup = () => { if (drag) drag.ended = true; };
  canvas.onpointercancel = () => { drag = null; };
  function activate(el,label,fn) {
    el.setAttribute("tabindex",0);
    el.setAttribute("role","button");
    el.setAttribute("aria-label",label);
    el.append(svg("title",{},label));
    el.onclick = e => { if (!drag?.moved || !e.detail) fn(); };
    el.onkeydown = e => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fn(); }
    };
  }
  function draw(selected) {
    const start = index * perPage;
    shown = pairs.slice(start,start+perPage);
    const nodes = new Map();
    for (const pair of shown) {
      for (const ip of [pair.src,pair.dst]) if (!nodes.has(ip)) nodes.set(ip,{ip,in:0,out:0});
      nodes.get(pair.src).out++;
      nodes.get(pair.dst).in++;
    }
    stats.textContent = (focus ? "Focused on " + focus + " · " : "") + pairs.length + " directions · " +
      pairs.reduce((n,p) => n+p.packets,0).toLocaleString() + " of " + evidence.packets.toLocaleString() +
      " recorded packets · " + nodes.size + " addresses on this page";
    mapStats = stats.textContent;
    caption.textContent = shown.length ? (start+1) + "–" + (start+shown.length) + " of " + pairs.length : "No matches";
    back.disabled = !index;
    more.disabled = start+shown.length >= pairs.length;
    canvas.replaceChildren();
    drag = null;
    const marker = svg("marker",{id:"topo-tip", viewBox:"0 0 10 10", refX:9, refY:5,
      markerWidth:10, markerHeight:10,orient:"auto",markerUnits:"userSpaceOnUse"});
    marker.append(svg("path",{d:"M0 0 L10 5 L0 10Z",fill:"currentColor"}));
    const defs = svg("defs",{});
    defs.append(marker);
    canvas.append(defs);
    const columns = [[],[],[]];
    for (const item of nodes.values()) columns[item.in ? (item.out ? 1 : 2) : 0].push(item);
    const used = columns.filter(c => c.length);
    width = used.length === 3 ? 880 : used.length === 2 ? 720 : 540;
    height = Math.max(420,Math.max(...columns.map(c=>c.length))*94+70);
    used.forEach((list,col) => list.forEach((item,i) => {
      item.x = used.length === 1 ? width/2 : 165 + col*(width-330)/(used.length-1);
      item.y = 45 + (i+0.5)*(height-90)/list.length;
    }));
    positions = [...nodes.values()];
    const edges = [];
    function highlight(ip, pair) {
      for (const edge of edges) {
        const active = pair ? edge.pair === pair : [edge.pair.src,edge.pair.dst].includes(ip);
        edge.group.classList.toggle("chosen",active);
        edge.group.classList.toggle("faded",!active);
      }
      for (const item of nodes.values())
        item.group.classList.toggle("chosen", pair ? [pair.src,pair.dst].includes(item.ip) : item.ip === ip);
    }
    function overview() {
      panel.replaceChildren(html("h3",shown.length ? "Inspect a direction" : "No matching directions"),
        html("p",shown.length ? "Ordered by packet count. Select a node for inventory context." : "Try resetting filters."));
      list(shown);
      for (const {group} of edges) group.classList.remove("chosen","faded");
      for (const item of nodes.values()) item.group.classList.remove("chosen");
      panel.scrollTop = 0;
    }
    function inspect(pair) {
      highlight(null,pair);
      panel.replaceChildren(button("All directions",overview),html("h3","Packet direction"),html("strong",pair.src+" → "+pair.dst),
        html("p",pair.packets+" packets · Section / interface "+scope.value));
      for (const row of pair.rows) {
        panel.append(html("h4",service(row)+(fresh.has(row) ? " · Newly observed" : "")),html("p",row.packets+" packets · "+row.timed_packets+" timed"),
          html("p","First: "+(row.first_seen || "Untimed")),html("p","Last: "+(row.last_seen || "Untimed")));
      }
      panel.scrollTop = 0;
    }
    function list(rows) {
      for (const pair of rows) panel.append(button(pair.src+" → "+pair.dst+" · "+pair.packets,()=>inspect(pair)));
    }
    function inspectNode(ip) {
      highlight(ip,null);
      panel.replaceChildren(button("All directions",overview),html("h3",ip));
      const matches = data.inventory[ip] || [];
      panel.append(html("p",matches.length ? "Snapshot inventory by IP. Identity across interfaces is unverified." :
        "Address only. No inventory match in this snapshot."));
      for (const host of matches) {
        for (const [key,value] of Object.entries(host))
          panel.append(html("p",key.replace("_"," ")+" · "+value));
      }
      panel.append(button("Focus on this address",()=>{ focus=ip; query.value=""; filter(); }),
        html("h4","Directions on this page"));
      list(shown.filter(p=>p.src===ip || p.dst===ip));
      panel.scrollTop = 0;
    }
    for (const pair of shown) {
      const group = svg("g",{class:pair.rows.some(r=>fresh.has(r)) ? "topo-edge topo-fresh" : "topo-edge"});
      const path = svg("path",{fill:"none","marker-end":"url(#topo-tip)",
        "stroke-width":Math.min(5,1.7+Math.log10(pair.packets))});
      const hit = svg("path",{fill:"none",stroke:"transparent","stroke-width":16});
      group.append(path,hit);
      group.onpointerdown = e => { drag=null; e.stopPropagation(); };
      activate(group,pair.src+" → "+pair.dst+" · "+pair.packets+" packets · "+pair.rows.map(service).join(", "),
        ()=>inspect(pair));
      canvas.append(group);
      edges.push({pair,group,path,hit});
    }
    for (const node of nodes.values()) {
      const ip = node.ip;
      const matches = data.inventory[ip] || [];
      const group = svg("g",{class:"topo-node"+(matches.length ? "" : " unknown")});
      group.append(svg("rect",{x:-98,y:-29,width:196,height:58,rx:11}),
        svg("text",{y:-3,"text-anchor":"middle"},ip.length>20 ? ip.slice(0,9)+"…"+ip.slice(-9) : ip),
        svg("text",{y:16,"text-anchor":"middle",class:"secondary"},matches.length ? "Inventory match" : "Address only"));
      node.group = group;
      activate(group,ip,()=>inspectNode(ip));
      group.onpointerdown = e => begin(e,node,position);
      canvas.append(group);
    }
    function position() {
      for (const n of nodes.values()) n.group.setAttribute("transform","translate("+n.x+" "+n.y+")");
      for (const {pair,path,hit} of edges) {
        const a = nodes.get(pair.src), b = nodes.get(pair.dst);
        const side = a.y < b.y ? 1 : -1;
        const dir = a.x < b.x ? 1 : -1;
        let d;
        if (a === b) {
          d = "M"+(a.x-45)+" "+(a.y-30)+" c-60 -64 150 -64 90 0";
        } else if (Math.abs(a.x-b.x)<212) {
          d = "M"+(a.x+side*99)+" "+a.y+" C"+(a.x+side*168)+" "+a.y+" "+(b.x+side*168)+" "+b.y+" "+(b.x+side*99)+" "+b.y;
        } else {
          const mid = (a.x+b.x)/2;
          const y1 = a.y+dir*7, y2 = b.y+dir*7;
          // Route across the middle column through the closest gap between nodes.
          if (used.length === 3 && Math.abs(a.x-b.x) > 500) {
            const gap = (height-90)/columns[1].length;
            const lane = 45 + Math.round(((y1+y2)/2-45)/gap)*gap;
            const u = mid-dir*132, v = mid+dir*132;
            d = "M"+(a.x+dir*99)+" "+y1+" C"+u+" "+y1+" "+u+" "+lane+" "+(mid-dir*100)+" "+lane+
              " H"+(mid+dir*100)+" C"+v+" "+lane+" "+v+" "+y2+" "+(b.x-dir*99)+" "+y2;
          } else {
            d = "M"+(a.x+dir*99)+" "+y1+" C"+mid+" "+y1+" "+mid+" "+y2+" "+(b.x-dir*99)+" "+y2;
          }
        }
        path.setAttribute("d",d);
        hit.setAttribute("d",d);
      }
    }
    position();
    fit();
    if (shown.includes(selected)) inspect(selected);
    else overview();
  }
  const selected = evidence.flows[selectedRow];
  if (selected) scope.value = context(selected);
  scope.onchange();
  if (selected) {
    port.value = service(selected);
    filter();
    const found = pairs.findIndex(pair=>pair.rows.includes(selected));
    if (found >= 0) {
      index = Math.floor(found/perPage);
      display(pairs[found]);
    }
  }
}
