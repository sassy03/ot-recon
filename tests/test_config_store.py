import json

import pytest

from ot_recon.core import config, config_schema, config_store


@pytest.fixture
def base(tmp_path, monkeypatch):
    path = tmp_path / "config.yaml"
    path.write_text("""scope:
  allowed: [192.0.2.0/24]
  exclude: [192.0.2.3]
  max_addresses: 64
cve:
  api_key: base-secret
""")
    monkeypatch.setattr(config, "DEFAULT_CONFIG_PATH", path)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    return path


@pytest.mark.parametrize("text", [
    "[]", "scope: [", "scope: {allowed: []}", "scope: {allowed: [192.0.0.0/16]}",
    "scope: {exclude: []}", "scope: {max_addresses: 65}", "scope: {max_addresses: true}",
    "scope: {allowed: [192.0.2.1/24]}", "scope: {exclude: [12]}",
    "output: {format: xml}", "output: {outfile: '../escape'}", "output: {keep_snapshots: 0}",
    "cve: {live_lookup: 'false'}", "cve: {api_key: secret}", "cve: {request_timeout: .inf}",
    "audit: {enabled: false}", "poc: {enabled: true}", "scan: {exclude_self: false}",
    "scope: {allowed: [], allowed: []}", "a: &a [*a]", "!!python/object:zip {}",
    "zones: {unknown: [bad]}", "conduits: [{from: a, to: b, ports: [1]}]",
    "segmentation_exceptions: [{}]", "unknown: true", "x" * 131073,
], ids=lambda text: text[:48])
def test_invalid_or_unsafe_draft(base, text):
    with pytest.raises(ValueError):
        config_schema.resolve(text)


def test_layers_and_redacted_preview(base, monkeypatch):
    text = """scope:
  allowed: [192.0.2.0/28]
  max_addresses: 16
output: {format: html}
zones:
  office: [192.0.2.0/28]
  control: [192.0.2.16/28]
conduits: [{from: office, to: control, ports: [443]}]
"""
    cfg, view = config_schema.resolve(text)
    assert cfg["scope"]["exclude"] == ["192.0.2.3"]
    fields = {r["field"]: r for r in view["fields"]}
    assert fields["output.format"]["source"] == "Site"
    assert fields["scope.exclude"]["source"] == "Base YAML"
    assert fields["audit.enabled"]["source"] == "Built-in"
    assert view["credential"] == "Base YAML"
    monkeypatch.setenv("NVD_API_KEY", "environment-secret")
    cfg, view = config_schema.resolve(text)
    assert cfg["cve"]["api_key"] == "environment-secret"
    assert "secret" not in json.dumps(view)
    assert view["credential"] == "Environment"


def test_revisions_rollback_and_restore(tmp_path, base):
    save = config_store.save
    text = "# preserve\noutput: {format: csv}\n"
    original = save(tmp_path, name="North", reason="install", text=text)
    key = {"site": original["site"], "expected": original["revision"]}
    with pytest.raises(config_store.Conflict):
        save(tmp_path, name="north", text="{}", reason="duplicate")
    with pytest.raises(ValueError):
        save(tmp_path, name="East", text="bad", reason="invalid", **key)
    assert config_store.read(tmp_path, key["site"]) == original
    second = save(tmp_path, name="East", reason="rename", text="{}", **key)
    with pytest.raises(config_store.Conflict):
        save(tmp_path, name="stale", reason="conflict", text="{}", **key)
    with pytest.raises(ValueError):
        save(tmp_path, name="East", reason=" ", text="{}", **key)
    restored = save(tmp_path, name="East", reason="undo", site=key["site"],
                    expected=second["revision"], restore=original["revision"])
    assert len(restored["history"]) == 3
    assert restored["yaml"] == text
    assert restored["history"][0]["operator"]
    assert restored["history"][0]["restored"] == original["revision"]
    assert config_store.sites(tmp_path)[0]["name"] == "East"
    base.write_text("scope: {max_addresses: 0}")
    with pytest.raises(ValueError):
        config_store.pin(tmp_path, {"site": key["site"], "revision": restored["revision"]})
