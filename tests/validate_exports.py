"""CI-only interoperability checks using independent parsers on real exports."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import jsonschema
import stix2

from ot_recon import sdk
from ot_recon.core import assets


def main():
    schema = sdk.schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    with TemporaryDirectory() as root:
        folder = Path(root)
        snapshot = folder / "synthetic.json"
        snapshot.write_text(json.dumps({"hosts": [
            {"ip": "192.0.2.1", "vendor": "Example", "serial_number": "01", "risk_score": 20,
             "risks": [{"finding": "example", "severity": "High", "cve": "CVE-2025-12345"}]}
        ]}), encoding="utf-8")
        with patch.object(assets, "DATABASE", folder / "assets.sqlite3"):
            assets.ingest("training", snapshot)
            sdk.export("training", folder / "inventory.json")
            sdk.export("training", folder / "references.json", kind="stix")
        inventory = json.loads((folder / "inventory.json").read_text(encoding="utf-8"))
        jsonschema.validate(inventory, schema)
        bundle = stix2.parse((folder / "references.json").read_text(encoding="utf-8"), version="2.1")
        assert bundle.objects[0].external_references[0].external_id == "CVE-2025-12345"


if __name__ == "__main__":
    main()
