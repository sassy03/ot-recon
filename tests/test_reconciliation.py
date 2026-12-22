import pytest

from ot_recon.core.reconciliation import reconcile

IP = "10.0.0.1"
DEVICE = dict(vendor="Acme", serial_number="001", model="CPU")


@pytest.mark.parametrize("ip,fields,reason", [
    (IP, {"vendor": "ACME"}, "vendor_serial_ip"),
    (IP, {"serial_number": "1"}, "possible_replacement"),
    (IP, {"serial_number": None}, "insufficient_identity"),
    (IP, {"identity_evidence": {"serial_number": [{"kind": "inferred", "value": "001"}]}},
     "insufficient_identity"),
    (IP, {"identity_conflicts": {"model": ["A", "B"]}}, "conflicting_evidence"),
    ("10.0.0.2", {}, "possible_reassignment"),
])
def test_match_requires_corroboration(ip, fields, reason):
    rows = list(reconcile([(7, IP, DEVICE)], {ip: dict(DEVICE, **fields)}))
    assert rows == [(ip, 7 if reason == "vendor_serial_ip" else None, reason, [7])]


def test_shared_identifiers_never_merge():
    rows = list(reconcile([], {IP: DEVICE, "10.0.0.2": DEVICE}))
    assert all(r[1:3] == (None, "duplicate_identifier") for r in rows)
