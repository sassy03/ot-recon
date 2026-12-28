// Polling follows the page. Sampling belongs to the server and survives navigation.
let liveTimer, liveSession, liveRevision = 0;

function liveRate(value) {
  if (value == null) return "—";
  const unit = value >= 1e9 ? 3 : value >= 1e6 ? 2 : value >= 1e3 ? 1 : 0;
  return (value / 1000 ** unit).toFixed(unit ? 2 : 0) + [" b/s", " kb/s", " Mb/s", " Gb/s"][unit];
}

function paintMonitor(data) {
  liveSession = data;
  const running = data.state === "running";
  for (const key of ["interface", "interval", "duration", "refresh"]) $("live-" + key).disabled = running;
  $("live-start").disabled = running || !$("live-interface").value;
  $("live-stop").disabled = !running;
  $("live-save").disabled = !data.id;
  $("live-status").textContent = data.id ?
    [data.state, data.interface, data.count + " intervals", data.resets + " resets"].join(" · ") :
    "Idle. Select an adapter to begin.";
  $("live-error").textContent = data.error || "";
  if (running) {
    $("live-interface").value = data.interface;
    $("live-interval").value = data.interval;
    $("live-duration").value = data.duration;
  }
  const rows = data.samples || [];
  const last = rows.at(-1);
  const total = data.totals;
  $("live-outbound").textContent = total?.packets_sent || total?.bytes_sent ?
    "Outbound activity observed on this adapter. Counters include all applications and the operating system." : "";
  const cards = $("live-cards");
  cards.replaceChildren();
  for (const [name, value, pps] of [
    ["Receive", liveRate(last?.rx_bps), last?.rx_pps],
    ["Transmit", liveRate(last?.tx_bps), last?.tx_pps],
    ["Errors · in + out", total ? total.errin + total.errout : "—"],
    ["Drops · in + out", total ? total.dropin + total.dropout : "—"]
  ]) {
    const card = element("div", name);
    card.append(element("strong", value));
    if (pps != null) card.append(element("small", pps.toFixed(1) + " packets/s"));
    cards.append(card);
  }
  const peak = Math.max(0, ...rows.map(r => Math.max(r.rx_bps || 0, r.tx_bps || 0)));
  $("live-scale").textContent = "Peak " + liveRate(peak);
  const chart = $("live-chart");
  chart.replaceChildren();
  for (const row of rows) {
    const bar = element("div");
    bar.title = new Date(row.time).toLocaleTimeString() + " · " + (row.reset ? "Counter reset" :
      "In " + liveRate(row.rx_bps) + " · Out " + liveRate(row.tx_bps));
    if (row.reset) bar.className = "gap";
    else for (const rate of [row.rx_bps, row.tx_bps]) {
      const column = element("i");
      column.style.height = (peak ? 100 * rate / peak : 0) + "%";
      bar.append(column);
    }
    chart.append(bar);
  }
  $("live-totals").textContent = total ?
    "Received " + total.bytes_recv.toLocaleString() + " bytes · Sent " + total.bytes_sent.toLocaleString() +
    " bytes · " + (total.packets_recv + total.packets_sent).toLocaleString() + " packets" : "Waiting for samples";
}

async function refreshMonitor(action = "", body) {
  const rev = ++liveRevision;
  clearTimeout(liveTimer);
  try {
    if (action === "interfaces") {
      const list = await api("/api/monitor/interfaces");
      if (rev !== liveRevision) return;
      const select = $("live-interface");
      const previous = select.value;
      select.replaceChildren();
      option(select, "", "Choose adapter");
      for (const name of list.interfaces) option(select, name, name);
      if (list.interfaces.includes(previous)) select.value = previous;
      action = "";
    }
    const data = await api("/api/monitor" + (action ? "/" + action : ""),
      action ? {method:"POST", body:JSON.stringify(body)} : {});
    if (rev !== liveRevision) return;
    paintMonitor(data);
    if (data.state === "running") liveTimer = setTimeout(() => refreshMonitor(), 1000);
  } catch (err) {
    if (rev !== liveRevision) return;
    $("live-error").textContent = err.message;
    if (action === "start") {
      $("live-start").disabled = false;
      await refreshMonitor();
      if (liveSession?.state !== "running") $("live-error").textContent = err.message;
    } else if (action !== "interfaces") liveTimer = setTimeout(() => refreshMonitor(), 3000);
  }
}

function monitorPage(active) {
  ++liveRevision;
  clearTimeout(liveTimer);
  if (active) return refreshMonitor("interfaces");
}

$("live-interface").onchange = () => { $("live-start").disabled = !$("live-interface").value; };
$("live-refresh").onclick = () => monitorPage(true);
$("live-form").onsubmit = event => {
  event.preventDefault();
  $("live-start").disabled = true;
  return refreshMonitor("start", {interface:$("live-interface").value, interval:Number(val("live-interval")),
    duration:Number(val("live-duration"))});
};
$("live-stop").onclick = () => refreshMonitor("stop", {id:liveSession.id});
$("live-save").onclick = () => {
  const link = element("a");
  link.href = URL.createObjectURL(new Blob([JSON.stringify(liveSession, null, 2)], {type:"application/json"}));
  link.download = "monitor-" + liveSession.id + ".json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
};
