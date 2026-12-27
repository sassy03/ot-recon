# ot_recon/core/alerting.py
#
# Drift alert delivery: hand the drift verdict to something that can act on it
# (a ticketing webhook, Slack-compatible endpoint, ...).
#
# Delivery is deliberately best-effort: a dead webhook prints a loud failure
# but never changes the exit code, because gating belongs to --fail-on /
# --fail-on-drift. An alert that silently "succeeds" is worse than a loud one
# that fails.

import csv
import io
import json
import urllib.error
import urllib.request

USER_AGENT = "ot-recon"


def drift_payload(result, baseline_ts=None, host_count=None):
    """The JSON body posted for a drift verdict."""

    payload = {
        "tool": USER_AGENT,
        "kind": "drift",
        "baseline": baseline_ts,
        "hosts": host_count,
        "worst": result.get("worst"),
        "counts": result.get("counts", {}),
        "events": result.get("events", []),
        **({"limitations": result["limitations"]} if result.get("limitations") else {}),
    }

    if result.get("review"):
        # Keep operator identities, tickets and free-text decisions local.
        payload["review"] = {k: result["review"][k] for k in ("baseline", "pending", "acknowledged")}
        payload["events"] = []
        for event in result["events"]:
            public = dict(event)
            public["acknowledged"] = bool(public.pop("acknowledgement", None))
            payload["events"].append(public)
    return payload


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def post_json(url, payload, timeout=5.0, *, approved=False):
    """POST payload as JSON; return (ok, detail). Never raises."""

    url = str(url or "").strip()

    if not url.lower().startswith(("http://", "https://")):
        return False, "webhook URL must be http(s)"

    request = urllib.request.Request(
        url,
        data=json.dumps(payload, default=str).encode(),
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
        method="POST",
    )

    try:
        send = urllib.request.build_opener(_NoRedirect()).open if approved else urllib.request.urlopen
        with send(request, timeout=timeout) as response:
            status = getattr(response, "status", None) or response.getcode()
            if 200 <= status < 300:
                return True, f"HTTP {status}"
            return False, f"unexpected HTTP status {status}"
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code} from webhook"
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        if approved:
            return False, "delivery unavailable"
        reason = getattr(e, "reason", None) or e
        return False, str(reason)


def deliver_drift(url, result, baseline_ts=None, host_count=None, timeout=5.0, *, approved=False):
    """Post a drift verdict, but only when there is something to say.

    Returns (sent, detail); (False, reason) when there were no events, so the
    caller can decide whether silence is worth mentioning.
    """

    events = result.get("events") or []

    if not events:
        return False, "no drift events"

    return post_json(url, drift_payload(result, baseline_ts, host_count), timeout=timeout, approved=approved)


def events_csv(events, review=None):
    """Drift events as CSV text: one row per event, worst first."""

    events = sorted(events or [], key=_severity_key)

    buffer = io.StringIO()
    columns = ["severity", "kind", "ip", "summary"]
    reviewed = review is not None or any("event_id" in event for event in events)
    if reviewed:
        columns.extend(["baseline", "event_id", "maintenance", "window_ids", "acknowledged"])
    writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    for event in events:
        if reviewed:
            event = dict(event, baseline=(review or {}).get("baseline", ""),
                         window_ids=" ".join(map(str, event.get("window_ids", []))),
                         acknowledged=bool(event.get("acknowledgement")))
        writer.writerow(event)

    return buffer.getvalue()


def _severity_key(event):
    order = ("critical", "high", "medium", "low", "info")

    try:
        return order.index(str(event.get("severity", "")).lower())
    except ValueError:
        return len(order)
