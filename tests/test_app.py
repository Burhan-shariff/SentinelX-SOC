from conftest import post, token


def test_setup_then_login_flow(client):
    assert client.get("/").status_code == 302
    r = post(client, "/setup", {"username": "admin1", "password": "short"}, page="/setup")
    assert b"12 characters" in r.data                       # weak password rejected
    post(client, "/setup", {"username": "admin1", "password": "correct-horse-battery"}, page="/setup")
    assert client.get("/setup").status_code == 302          # setup closes after first user
    r = post(client, "/login", {"username": "admin1", "password": "correct-horse-battery"})
    assert r.status_code == 302 and client.get("/dashboard").status_code == 200


def test_post_without_csrf_is_rejected(client):
    assert client.post("/login", data={"username": "a", "password": "b"}).status_code == 400


def test_login_lockout_after_repeated_failures(admin, client):
    post(client, "/logout", page="/dashboard")
    for _ in range(5):
        post(client, "/login", {"username": "admin1", "password": "wrong-password-x"})
    r = post(client, "/login", {"username": "admin1", "password": "correct-horse-battery"})
    assert r.status_code == 429                              # locked even with the right password


def test_security_headers(client):
    h = client.get("/login").headers
    assert h["X-Frame-Options"] == "DENY" and "default-src 'self'" in h["Content-Security-Policy"]


def test_viewer_cannot_simulate_or_manage_users(admin, client):
    post(client, "/users", {"username": "view1", "password": "another-long-pass", "role": "viewer"}, page="/users")
    post(client, "/logout", page="/dashboard")
    post(client, "/login", {"username": "view1", "password": "another-long-pass"})
    assert client.get("/simulate").status_code == 403
    assert client.get("/users").status_code == 403
    assert client.get("/events").status_code == 200


def test_simulated_failed_logins_make_one_alert(admin, appmod):
    post(admin, "/simulate", {"scenario": "failed"}, page="/simulate")
    db = appmod.get_db()
    assert db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 8
    alerts = db.execute("SELECT title,severity FROM alerts").fetchall()
    assert [(a["title"], a["severity"]) for a in alerts] == [("Repeated authentication failures", "High")]


def test_below_threshold_no_alert(appmod):
    for _ in range(4):
        appmod.add_event("authentication", "Failed login", "Warning", "bad pw", ip="192.0.2.9")
    assert appmod.get_db().execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0


def test_different_ips_are_not_combined(appmod):
    for i in range(8):
        appmod.add_event("authentication", "Failed login", "Warning", "bad pw", ip=f"192.0.2.{i}")
    assert appmod.get_db().execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0


def test_incident_workflow(admin, appmod):
    post(admin, "/simulate", {"scenario": "privilege"}, page="/simulate")
    aid = appmod.get_db().execute("SELECT id FROM alerts").fetchone()[0]
    post(admin, f"/incidents/create/{aid}", page="/alerts")
    post(admin, f"/incidents/create/{aid}", page="/alerts")          # duplicate is refused
    db = appmod.get_db()
    assert db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 1
    iid = db.execute("SELECT id FROM incidents").fetchone()[0]
    post(admin, f"/incidents/{iid}/status", {"status": "Resolved"}, page="/incidents")
    assert appmod.get_db().execute("SELECT status FROM incidents").fetchone()[0] == "Resolved"
    assert post(admin, "/incidents/999/status", {"status": "Open"}, page="/incidents").status_code == 404


def test_windows_import_dedupes(appmod):
    sample = [{"Id": 7001, "LevelDisplayName": "Error", "ProviderName": "Service Control Manager",
               "Message": "A service failed", "Time": "2026-12-08T10:00:00.0000000+00:00"}]
    assert appmod.import_windows_events(sample) == 1
    assert appmod.import_windows_events(sample) == 0
    assert appmod.get_db().execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1   # error-level rule


def test_api_summary_requires_login(client):
    assert client.get("/api/summary").status_code == 302


def test_dashboard_renders_with_open_alerts(admin):
    post(admin, "/simulate", {"scenario": "privilege"}, page="/simulate")
    r = admin.get("/dashboard")
    assert r.status_code == 200 and b'"severity": "High"' in r.data
