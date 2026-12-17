import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

# Everything OT-Recon writes - nmap XML, reports, history snapshots, the audit
# log, the NVD cache - lives under this one root. It defaults to the project's
# own output/ so a source checkout keeps its artifacts together. Set
# OT_RECON_OUTPUT_ROOT to point it somewhere else; an installed copy (where
# PROJECT_ROOT is inside site-packages) should always set it, or OT-Recon
# writes into the Python installation.
OUTPUT_DIR = Path(
    os.environ.get("OT_RECON_OUTPUT_ROOT") or PROJECT_ROOT / "output"
).expanduser()
DATA_DIR = PROJECT_ROOT / "data"

DISCOVERY_XML = OUTPUT_DIR / "discovery.xml"
SCAN_XML = OUTPUT_DIR / "scan.xml"
UDP_SCAN_XML = OUTPUT_DIR / "scan_udp.xml"
PORTS_YAML = DATA_DIR / "ports.yaml"
CVE_DB_YAML = DATA_DIR / "cve_db.yaml"
KEV_YAML = DATA_DIR / "kev.yaml"
HISTORY_DIR = OUTPUT_DIR / "history"

# Where user-authored, lab-gated CVE PoC modules live. Created by
# `ot-recon poc scaffold`; never imported by the normal scan pipeline.
POC_DIR = PROJECT_ROOT / "pocs"

# Auto-populated by live NVD lookups (see core/nvd_client.py). Separate
# from the hand-curated CVE_DB_YAML on purpose: the curated file is a
# trusted, version-controlled seed; this is a generated, growing cache.
CVE_CACHE_JSON = OUTPUT_DIR / "cve_cache.json"

# One JSON-Lines file per scan recording every command the tool ran.
AUDIT_DIR = OUTPUT_DIR / "audit"