"""Offline regression corpus. No network, system clocks or device dependencies."""
from itertools import permutations
import json
from pathlib import Path

import pytest

from ot_recon import sdk
from ot_recon.core import assets, evidence, fleet, history, reconciliation

CORPUS = Path(__file__).parent / "fixtures" / "replay"


@pytest.mark.parametrize("keep", [None, 0, 1])
def test_multi_year_replay(keep, tmp_path, monkeypatch):
    monkeypatch.setattr(assets.runner, "current_user", lambda: "training")
    case = json.loads((CORPUS / "lifecycle.json").read_text())
    site = case["site"]
    inputs = []
    for index, source in enumerate(case["runs"]):
        path = tmp_path / f"{index}.json"
        path.write_text(json.dumps(source))
        inputs.append(path)
        result = assets.ingest(site, path, keep=keep)
        row, = result["observations"]
        assert row["reason"] == case["reasons"][index]
        if not index:
            original = row["asset"]
        if index == 2:
            assets.decide(site, "confirm", original, row["observation"], "move confirmed")
        if index == 3:
            assets.decide(site, "separate", observation=row["observation"], note="new equipment")
            assets.decide(site, "retire", original, note="replacement verified")
        with assets.registry(site) as db:
            _, archived = fleet.load(db, site, result["run"])
            assert archived == history.migrate_snapshot(source)
    timeline = assets.inspect(site, "timeline", original)
    assert [r["events"][0]["kind"] for r in timeline["timeline"]] == case["events"]
    current = sdk.inventory(site)
    assert [[r[k] for k in ("asset_id", "status", "ip", "serial_number")]
            for r in current["assets"]] == case["expected"]
    for path in reversed(inputs):
        assert assets.ingest(site, path)["replay"]
    assert assets.inspect(site, "timeline", original) == timeline
    assert sdk.inventory(site) == current


def test_matching_is_invariant_to_host_order():
    rows = [(f"192.0.2.{n}", {"vendor": "Example", "serial_number": str(n // 2)})
            for n in range(1, 6)]
    reference = list(reconciliation.reconcile([], dict(rows)))
    for order in permutations(rows):
        assert list(reconciliation.reconcile([], dict(order))) == reference


def test_damaged_archive_never_becomes_a_baseline(tmp_path):
    path = tmp_path / "one.json"
    path.write_text('{"hosts": []}')
    run = assets.ingest("training", path, keep=0)["run"]
    with assets.registry("training") as db:
        db.execute("UPDATE archives SET payload=?", (b"bad",))
        with pytest.raises(ValueError, match="Damaged"):
            fleet.load(db, "training", run)


def test_digest_read_bound_does_not_grow_with_source():
    class SizedStream:
        remaining = 37 * 1024 * 1024 + 29
        reads = 0

        def read(self, n):
            assert 0 < n <= 1024 * 1024
            self.reads += 1
            length = min(n, self.remaining)
            self.remaining -= length
            return bytes(length)

    source = SizedStream()
    size = source.remaining
    assert evidence.transfer(source)["bytes"] == size
    assert source.reads >= 39
