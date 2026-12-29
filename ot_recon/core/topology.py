"""Read-only projection and self-contained view of recorded communication evidence."""
from collections import defaultdict
import json
from pathlib import Path

from . import communications, policy_view, storage


STATIC = Path(__file__).resolve().parents[1] / "webapp" / "static"
CONTEXT = ("vendor", "model", "type", "zone", "risk_severity", "firmware")


def project(snapshot, name):
    """Preserve capture-local identities. Host attributes only provide IP-level context."""
    scan = snapshot.get("scan") or {}
    recorded = communications.projection(scan)
    result = dict(snapshot=name, snapshot_id=snapshot["snapshot_id"], communications=recorded,
                  inventory={}, warnings=[], policy=policy_view.project(scan, recorded),
                  protocol_hosts=communications.protocol_counts(scan))
    if recorded is None:
        return result
    quality = scan["passive"].get("quality") or {}
    if isinstance(quality, dict) and isinstance(quality.get("warnings"), list):
        result["warnings"] = [w for w in quality["warnings"] if isinstance(w, str)]
    addresses = {r[key] for r in recorded["flows"] for key in ("src", "dst")}
    inventory = defaultdict(list)
    for host in snapshot["hosts"]:
        ip = host.get("ip")
        if isinstance(ip, str) and ip in addresses:
            inventory[ip].append({key: host[key] for key in CONTEXT if isinstance(host.get(key), str)})
    result["inventory"] = dict(inventory)
    return result


def export(snapshot, name, target):
    if target.suffix.lower() != ".html":
        raise ValueError("Choose a new .html destination for the topology.")
    data = project(snapshot, name)
    if data["communications"] is None:
        raise ValueError("This snapshot has no recorded communication evidence.")
    write_html(data, target)
    return len(data["communications"]["flows"])


def write_html(data, target):
    if target.suffix.lower() != ".html":
        raise ValueError("Choose a new .html destination.")
    target.parent.mkdir(parents=True, exist_ok=True)
    # Only shipped markup and renderer code are executable. Escape the raw-text
    # script delimiter even when it occurs inside a JSON string or filename.
    with storage.output(target) as stream:
        stream.write("""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>OT-Recon | Network topology</title><style>""")
        stream.write((STATIC / "topology.css").read_text(encoding="utf-8"))
        stream.write('</style><body class="topo-file"><main><h1>OT-Recon / Network topology</h1>'
                     '<div id="graph"></div></main><script type="application/json" id="evidence">')
        for part in json.JSONEncoder(ensure_ascii=True, allow_nan=False, separators=(",", ":")).iterencode(data):
            stream.write(part.replace("<", "\\u003c"))
        stream.write("</script><script>")
        stream.write((STATIC / "topology.js").read_text(encoding="utf-8"))
        if "frames" in data:
            stream.write("\n" + (STATIC / "playback.js").read_text(encoding="utf-8"))
            renderer = "renderPlayback"
        else:
            renderer = "renderTopology"
        stream.write("\n" + renderer + "(document.getElementById('graph'), "
                     "JSON.parse(document.getElementById('evidence').textContent));</script></body></html>")
