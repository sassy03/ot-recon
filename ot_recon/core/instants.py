"""Offset-required ISO timestamps preserving up to nanoseconds on Python 3.10."""
import re
from datetime import datetime, timezone


def parse(value):
    """Require absolute instants. Accept nanosecond capture times on Python 3.10."""
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d{1,9})?)?(?:Z|[+-]\d\d:[0-5]\d)", value
    ):
        raise ValueError("Use ISO 8601 with an explicit offset, e.g. 2026-06-01T09:00:00Z.")
    fraction = re.search(r"\.(\d+)", value)
    nanos = (fraction[1] if fraction else "").ljust(9, "0")
    text = re.sub(r"\.\d+", "." + nanos[:6], value)
    try:
        instant = datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)
        return instant, int(nanos[6:])
    except (OverflowError, ValueError) as exc:
        raise ValueError("Invalid review time.") from exc


def iso(precise):
    instant, tail = precise
    if not tail:
        return instant.isoformat()
    return instant.isoformat(timespec="microseconds")[:-6] + f"{tail:03d}+00:00"
