"""Resolve approved drift notification names without exposing delivery URLs."""

import json
import math
import os
import re
from urllib.parse import urlsplit


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate destination")
    return result


def destinations():
    """None preserves legacy direct API URLs. An empty mapping disables delivery."""
    raw = os.environ.get("OT_RECON_WEBHOOKS")
    if raw is None:
        return None
    try:
        routes = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(routes, dict):
            raise ValueError()
        for name, url in routes.items():
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", name):
                raise ValueError()
            if not isinstance(url, str) or any(ord(c) <= 32 for c in url):
                raise ValueError()
            parsed = urlsplit(url)
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                    or parsed.fragment or parsed.port == 0 or "\\" in url):
                raise ValueError()
        return routes
    except (ValueError, RecursionError):
        raise ValueError("Invalid OT_RECON_WEBHOOKS. Check destination names and HTTPS URLs.") from None


def bind(args, routes):
    for key in ("webhook_timeout", "cve_timeout"):
        value = getattr(args, key, None)
        if value is not None and (not 0 < value <= 3600 or not math.isfinite(value)):
            raise ValueError("Timeout must be positive and at most 3600 seconds.")
    value = getattr(args, "webhook", None)
    if not value:
        return
    if routes is None and value.startswith(("https://", "http://")):
        return  # Compatibility for older clients on servers without a policy.
    if not routes or value not in routes:
        raise ValueError("Select a configured notification destination.")
    if args.command != "drift" and (not args.compare or getattr(args, "dry_run", False)):
        raise ValueError("Notifications require an explicit comparison and a non-preview job.")
    args._notification_url = routes[value]
