"""Controller report presentation uses only saved evidence."""

from copy import deepcopy
import re

from ot_recon.core import components, report_html, vendors


def section(*hosts):
    original = deepcopy(hosts)
    html = report_html.render_html(list(hosts))
    assert hosts == original
    assert 'href="#section-controllers"' in html
    assert set(re.findall('href="#([^"]+)"', html)) <= set(re.findall('id="([^"]+)"', html))
    return html.split('id="section-controllers">')[1].split("</section>")[0]


def test_s7_versions_and_state_are_independent():
    host = dict(ip="192.0.2.1", type="PLC", vendor="Siemens", model="Order code", firmware="Endpoint value",
                serial_number="000812", s7_installed_firmware="V2.9.2", s7_bootloader="V2.2.1",
                s7_basic_hardware_order_number="HW-01", s7_cpu_state="RUN",
                s7_szl_status={"0x0424": "ok", "0x0232": "refused"},
                s7_szl_diagnostics={"0x0232": {"userdata_error": "0xD401"}},
                identity_evidence={"vendor": [{"kind": "inferred", "value": "Siemens", "source": "record"}]})
    card = section(host)
    assert "Inferred &middot; record" in card and "000812" in card
    assert "Endpoint value" in card and "HW-01" in card
    assert "V2.9.2" in card.split("<b>CPU</b>")[1].split("</tr>")[0]
    assert "V2.2.1" in card.split("<b>Bootloader</b>")[1].split("</tr>")[0]
    assert "transition</dt><dd>RUN" in card and "Physical selector</dt><dd>Not assessed" in card
    assert "refused (S7 userdata error 0xD401)" in card
    host["s7_szl_status"]["0x0424"] = "failed"
    assert "RUN" not in section(host)


def test_chassis_order_conflicts_and_escaping():
    host = dict(ip="192.0.2.2", type="Safety PLC", rockwell_keyswitch="RUN", cip_device_state="Operational",
                chassis_modules=[{"slot": 10, "model": "I/O"}, {"slot": 2, "firmware": "A"},
                                 {"slot": 2, "firmware": "B"}, {"slot": 0, "model": "<script>"}],
                serial_number="001", identity_conflicts={"serial_number": ["001", "002"]})
    card = section(host)
    assert card.index("Slot 0") < card.index("Slot 2") < card.index("Slot 10")
    assert "Firmware conflict: A / B" in card and "Serial number</dt><dd>Disputed" in card
    assert "Operational" in card and "Keyswitch</dt><dd>RUN" in card
    assert "<script>" not in card and "&lt;script&gt;" in card


def test_saved_component_inventory_and_legacy_roles():
    host = dict(ip="192.0.2.3", type="PLC", vendor=vendors.BR_CONFIRMED,
                br={"cpu": {"model": "Example"}, "automation_runtime": {"version": "Q4", "build": "012"}})
    host["component_inventory"] = components.inventory(host)
    del host["br"]
    host["component_inventory"]["truncated"] = True
    card = section(host)
    assert "Example" in card and "Q4" in card and "012" in card
    assert "Component evidence truncated" in card and "Unresolved: CPU firmware" in card
    assert "No component records" in section(dict(ip="192.0.2.4", type="RTU", model="Legacy"))


def test_mixed_hosts_classification_and_links():
    hmi = dict(ip="192.0.2.5", type="HMI", vendor="Siemens")
    assert "section-controllers" not in report_html.render_html([hmi])
    assert "section-controllers" not in report_html.render_html([])
    adapter = dict(ip="192.0.2.6", type="Field Device", risk_score=75,
                   chassis_modules=[{"slot": 0, "device_type": "Programmable Logic Controller"}])
    inferred = dict(ip="192.0.2.7", type="PLC", evidence_based=False, detection_method="port_signature")
    card = section(inferred, hmi, adapter)
    assert hmi["ip"] not in card and adapter["ip"] in card and inferred["ip"] in card
    assert 'href="#controller-2"' in card and 'href="#controller-0"' in card
    assert "Inferred &middot; port signature" in card
