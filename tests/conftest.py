import importlib, os, sys, re
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


@pytest.fixture()
def appmod(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINELX_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv("SENTINELX_SECRET", "test-secret")
    import database, detector
    import app as app_module
    importlib.reload(app_module)
    app_module.init_db()
    app_module.FAILS.clear()
    app_module.app.config["TESTING"] = True
    return app_module


@pytest.fixture()
def client(appmod):
    return appmod.app.test_client()


def token(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def post(client, path, data=None, page="/login"):
    d = dict(data or {})
    d["csrf_token"] = token(client, page)
    return client.post(path, data=d)


@pytest.fixture()
def admin(client):
    post(client, "/setup", {"username": "admin1", "password": "correct-horse-battery"}, page="/setup")
    post(client, "/login", {"username": "admin1", "password": "correct-horse-battery"})
    return client
