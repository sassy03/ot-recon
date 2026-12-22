"""Versioned read-only inventory exports. No transport or UI dependencies."""
import csv
import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from ot_recon.core import assets

VERSION = 1
FORMATS = ("inventory", "cmdb", "stix")
COLUMNS = ("site", "asset_id", "status", "ip", "vendor", "model", "serial_number",
           "firmware", "criticality", "risk_score", "observation", "source_digest")


def schema():
    return json.loads(Path(__file__).with_name("inventory-v1.schema.json").read_text(encoding="utf-8"))


def _text(value):
    return str(value) if value is not None else None


def inventory(site="default", *, version=VERSION):
    """Read one consistent view of the latest linked observation for each asset."""
    if type(version) is not int or version != VERSION:
        raise ValueError("Unsupported inventory contract version.")
    if not isinstance(site, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", site):
        raise ValueError("Invalid site.")
    result = {"version": VERSION, "site": site, "assets": []}
    if not assets.DATABASE.exists():
        return result
    uri = assets.DATABASE.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"assets", "observations", "assessments", "runs", "journal"} <= tables:
            raise ValueError("Registry needs an upgrade. Run assets list and replay saved snapshots.")
        rows = db.execute("""SELECT a.id, a.retired, o.ip, o.id AS observation, o.evidence,
            r.digest, e.evidence AS assessment,
            (SELECT detail FROM journal WHERE asset=a.id AND kind='criticality'
             ORDER BY id DESC LIMIT 1) AS level
            FROM assets a JOIN observations o ON o.id=(
                SELECT id FROM observations WHERE asset=a.id ORDER BY run DESC LIMIT 1)
            JOIN runs r ON r.id=o.run AND a.site=r.site
            LEFT JOIN assessments e ON e.observation=o.id
            WHERE a.site=? ORDER BY a.id""", (site,))
        for row in rows:
            identity = json.loads(row["evidence"])
            host = json.loads(row["assessment"])["hosts"][0] if row["assessment"] else {}
            entry = {k: _text(identity.get(k)) for k in ("vendor", "model", "serial_number", "firmware")}
            # The fixed v1 contract predates versioned host triage.
            legacy = (host.get("score_explanation") or {}).get("legacy") or {}
            entry.update(site=site, asset_id=assets.label(row["id"]), ip=row["ip"],
                         status="retired" if row["retired"] else "active",
                         observation=row["observation"], source_digest=row["digest"],
                         criticality=json.loads(row["level"])["level"] if row["level"] else None,
                         risk_score=legacy.get("score", host.get("risk_score")), conflicts=identity.get("identity_conflicts") or {},
                         evidence=identity.get("identity_evidence") or {},
                         findings=[{k: _text(item.get(k)) for k in ("rule_id", "finding_id", "severity",
                                   "finding", "cve")} for item in host.get("risks", [])])
            result["assets"].append(entry)
    return result


def project(data, profile=None):
    """A declarative field map. Values name public scalar fields only."""
    if type(data.get("version")) is not int or data["version"] != VERSION:
        raise ValueError("Incompatible inventory version.")
    if profile is None:
        profile = {"version": VERSION, "columns": {k: k for k in COLUMNS}}
    if not isinstance(profile, dict) or set(profile) != {"version", "columns"} or (
            type(profile["version"]) is not int or profile["version"] != VERSION):
        raise ValueError("Invalid CMDB profile version or keys.")
    columns = profile["columns"]
    if not isinstance(columns, dict) or not columns or any(
            not re.fullmatch("[A-Za-z][A-Za-z0-9_ ]{0,63}", title) or key not in COLUMNS
            for title, key in columns.items()):
        raise ValueError("Invalid CMDB column mapping.")
    return list(columns), [{title: row[key] for title, key in columns.items()} for row in data["assets"]]


def stix(data):
    """Share CVE references only, without asserting exploitability or disclosing hosts."""
    if type(data.get("version")) is not int or data["version"] != VERSION:
        raise ValueError("Incompatible inventory version.")
    codes = sorted({token.strip() for row in data["assets"] for finding in row["findings"]
                    for token in str(finding.get("cve") or "").split(",")
                    if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", token.strip())})
    stamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    bundle = {"type": "bundle", "id": f"bundle--{uuid4()}"}
    if codes:
        bundle["objects"] = [{"type": "vulnerability", "spec_version": "2.1",
                              "id": f"vulnerability--{uuid4()}", "created": stamp, "modified": stamp,
                              "name": code, "external_references": [{"source_name": "cve", "external_id": code}]}
                             for code in codes]
    return bundle


def _cell(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def export(site, destination, kind="inventory", profile=None):
    if kind not in FORMATS or (profile and kind != "cmdb"):
        raise ValueError("Choose inventory, cmdb or stix. Profiles apply to cmdb only.")
    data = inventory(site)
    if kind == "cmdb":
        mapping = json.loads(Path(profile).read_text(encoding="utf-8")) if profile else None
        if profile and mapping is None:
            raise ValueError("Empty CMDB profile.")
        fields, rows = project(data, mapping)
    else:
        payload = json.dumps(stix(data) if kind == "stix" else data, indent=2, allow_nan=False)
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="") as stream:
        if kind == "cmdb":
            writer = csv.writer(stream)
            writer.writerow(fields)
            writer.writerows([_cell(r[k]) for k in fields] for r in rows)
        else:
            stream.write(payload)
    return {"site": site, "path": str(path), "format": kind, "asset_count": len(data["assets"])}
