from ot_recon.core import vendors


def test_vendor_strings_are_stable():
    # These strings are persisted in reports and matched by the CVE and
    # coverage modules, so pin them explicitly.
    assert vendors.BR_CONFIRMED == "B&R Automation"
    assert vendors.BR_UNCONFIRMED == "B&R Automation (unconfirmed - port signature only)"


def test_port_sets():
    assert vendors.BR_DISTINCTIVE_PORTS == frozenset({11159, 11160, 11169})
    assert vendors.BR_SHARED_PORTS == frozenset({50000, 51000, 8084, 81})
    assert vendors.BR_HTTP_PORTS == frozenset({80, 81, 8084})
    assert vendors.BR_SAFETY_PORTS == frozenset({50000, 51000})
    assert vendors.BR_SAFETY_PORTS <= vendors.BR_SHARED_PORTS
    assert vendors.BR_RAW_PORTS == frozenset({11159, 11160, 11169, 50000, 51000})


def test_br_status_confirmed_and_unconfirmed():
    assert vendors.br_status({"vendor": vendors.BR_CONFIRMED}) == "confirmed"
    assert vendors.br_status({"vendor": vendors.BR_UNCONFIRMED}) == "unconfirmed"


def test_br_status_none_for_unknown_or_missing_vendor():
    assert vendors.br_status({}) is None
    assert vendors.br_status({"vendor": None}) is None
    assert vendors.br_status({"vendor": "Siemens"}) is None


def test_shared_ports_alone_do_not_establish_br():
    host = {
        "vendor": None,
        "ot_ports": [
            {"port": 50000, "state": "open", "protocol": "B&R SafeDESIGNER"},
            {"port": 8084, "state": "open", "protocol": "B&R mapp Cockpit"},
        ],
    }
    assert vendors.br_status(host) is None
