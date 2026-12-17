# ot_recon/core/vendors.py
#
# Single source of truth for vendor-specific constants used by the
# fingerprinter, classifier and risk engine.
#
# B&R Automation is the one vendor whose identity can be inferred from a
# port number alone (the PVI/ANSL engineering ports have no public
# specification). To keep that honest we distinguish:
#
#   confirmed    a probe response (br-info / mapp View / SDM) identified B&R
#   unconfirmed  only a B&R-specific PVI/ANSL port (11159/11160/11169) was
#                open; the device has not been positively identified
#
# Shared ports (50000/51000/8084/81) are used by B&R but also by other
# products, so they never establish the vendor by themselves - the
# fingerprinter records them as evidence/coverage only.

BR_CONFIRMED = "B&R Automation"
BR_UNCONFIRMED = "B&R Automation (unconfirmed - port signature only)"

# PVI / ANSL engineering ports: opened by B&R Automation Studio and not
# commonly used by other products.
BR_DISTINCTIVE_PORTS = frozenset({11159, 11160, 11169})

# Ports B&R uses that are also common on other products. Evidence only.
BR_SHARED_PORTS = frozenset({50000, 51000, 8084, 81})

# B&R web components (SDM / mapp View / mapp Cockpit) are probed over HTTP.
BR_HTTP_PORTS = frozenset({80, 81, 8084})

# SafeDESIGNER (safety-PLC programming) ports.
BR_SAFETY_PORTS = frozenset({50000, 51000})

# Raw B&R engineering ports that have no public probe. Used by coverage to
# tell the reader these were identified by port number only.
BR_RAW_PORTS = BR_DISTINCTIVE_PORTS | BR_SAFETY_PORTS


def br_status(host):
    """Return "confirmed", "unconfirmed" or None for a host.

    `host["vendor"]` is set by the fingerprinter:
      - BR_CONFIRMED when a probe identified B&R;
      - BR_UNCONFIRMED when only a distinctive PVI/ANSL port was seen.

    A bare shared port (50000/51000/8084/81) is deliberately NOT enough to
    call a device B&R, so this never guesses from ports here.
    """

    vendor = str(host.get("vendor") or "").strip()

    if vendor == BR_CONFIRMED:
        return "confirmed"

    if vendor == BR_UNCONFIRMED:
        return "unconfirmed"

    # Tolerate minor vendor-string variations (e.g. hand-built reports)
    # without treating an arbitrary vendor as B&R.
    if vendor.startswith("B&R Automation") and "unconfirmed" in vendor.lower():
        return "unconfirmed"

    return None
