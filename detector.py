"""Explainable starter detection rules.

Two kinds of rules:
  * detect()                  - single-event pattern rules
  * correlate_auth_failures() - threshold rule: N failed logins from the same
                                source inside a time window -> ONE alert
"""
from datetime import datetime, timedelta, timezone

AUTH_FAILURE_THRESHOLD = 5
AUTH_FAILURE_WINDOW_MIN = 10
AUTH_ALERT_TITLE = "Repeated authentication failures"


def is_auth_failure(kind, details):
    text = (kind + " " + details).lower()
    return any(k in text for k in ("failed login", "authentication failure"))


def detect(kind, details, level):
    """Return a finding dict for a single event, or None."""
    text = (kind + " " + details).lower()
    if is_auth_failure(kind, details):
        return None  # handled by correlate_auth_failures (needs history)
    if "privilege" in text:
        return {"title": "Privilege-change activity", "severity": "High",
                "description": "A privilege-related event was recorded. Confirm that the change was authorized."}
    if "unusual process" in text:
        return {"title": "Unusual process activity", "severity": "Medium",
                "description": "An event matched the demonstration endpoint rule. Review its context."}
    if level.lower() in ("error", "critical"):
        return {"title": "System error event", "severity": "Medium",
                "description": "A Windows event was recorded with error or critical severity."}
    return None


def correlate_auth_failures(db, source, ip, created_at):
    """Return a finding when failures from one (source, ip) reach the threshold
    inside the window and no alert for that group is already open in the window."""
    ts = datetime.fromisoformat(created_at)
    cutoff = (ts - timedelta(minutes=AUTH_FAILURE_WINDOW_MIN)).isoformat()
    ip = ip or ""
    rows = db.execute(
        "SELECT id,event_type,details FROM events WHERE source=? AND COALESCE(source_ip,'')=? AND created_at>=? AND created_at<=?",
        (source, ip, cutoff, created_at)).fetchall()
    hits = [r["id"] for r in rows if is_auth_failure(r["event_type"], r["details"])]
    if len(hits) < AUTH_FAILURE_THRESHOLD:
        return None
    marks = ",".join("?" * len(hits))
    already = db.execute(
        f"SELECT 1 FROM alerts WHERE title=? AND status!='Resolved' AND event_id IN ({marks}) LIMIT 1",
        (AUTH_ALERT_TITLE, *hits)).fetchone()
    if already:
        return None
    where = f" from {ip}" if ip else ""
    return {"title": AUTH_ALERT_TITLE, "severity": "High",
            "description": f"{len(hits)} failed-login events{where} within {AUTH_FAILURE_WINDOW_MIN} minutes "
                           f"(threshold {AUTH_FAILURE_THRESHOLD}). Verify whether this activity is expected."}
