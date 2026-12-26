"""Renders every dashboard page headlessly."""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "app.py")
PAGES = ["Overview", "Discovery", "Security Audit", "Password Recovery", "AI Password Analyzer",
         "Password Strength Prediction", "Security Testing Lab", "Monitoring", "AI Assistant",
         "Security Reports"]


@pytest.fixture(autouse=True, scope="module")
def isolated_db(tmp_path_factory):
    from database import db
    path = tmp_path_factory.mktemp("appdb") / "app.db"
    old = db.Database.__init__.__defaults__
    db.Database.__init__.__defaults__ = (path,)
    yield
    db.Database.__init__.__defaults__ = old


@pytest.mark.parametrize("page", PAGES)
def test_page_renders(page):
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.sidebar.radio[0].set_value(page).run()
    assert not at.exception, at.exception


def test_password_page_flow():
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.sidebar.radio[0].set_value("AI Password Analyzer").run()
    at.text_input[0].input("password123").run()
    assert not at.exception
    assert at.metric[0].value == "Weak"


def test_lab_and_router_flows():
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.sidebar.radio[0].set_value("Security Testing Lab").run()
    next(b for b in at.button if b.label == "Create accounts and run audit").click().run()
    assert not at.exception and at.dataframe
    at.sidebar.radio[0].set_value("Security Audit").run()
    at.button[0].click().run()
    assert not at.exception


def test_active_buttons_disabled_without_consent():
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.sidebar.radio[0].set_value("Monitoring").run()
    assert next(b for b in at.button if b.label == "Discover devices").disabled


def test_wpa2_lab_flow():
    at = AppTest.from_file(APP, default_timeout=120).run()
    at.sidebar.radio[0].set_value("Security Testing Lab").run()
    at.slider[0].set_value(100).run()
    next(b for b in at.button if b.label == "Run WPA2 simulation").click().run()
    assert not at.exception and at.dataframe
    at.sidebar.radio[0].set_value("Security Reports").run()
    assert not at.exception


def test_prediction_page_flow():
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.sidebar.radio[0].set_value("Password Strength Prediction").run()
    at.text_input[0].input("password123").run()
    assert not at.exception
    assert at.metric[0].value == "Weak"


def test_windows_recovery_flow_with_simulated_netsh(monkeypatch):
    from password_recovery import windows_profiles as win

    def fake(*args):
        if args == ("show", "profiles"):
            return "    All User Profile     : Test Net\n"
        return ("    Authentication         : WPA2-Personal\n"
                "    Security key           : Present\n    Key Content            : demo-key-12345\n")

    monkeypatch.setattr(win, "is_supported", lambda: True)
    monkeypatch.setattr(win, "_netsh", fake)
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.sidebar.radio[0].set_value("Password Recovery").run()
    assert not at.selectbox and not at.code          # nothing before consent
    at.sidebar.checkbox[0].check().run()
    at.checkbox(key=at.main.checkbox[0].key).check().run()
    next(b for b in at.button if b.label == "Reveal password").click().run()
    assert not at.exception
    assert at.code[0].value == "demo-key-12345"
    at.sidebar.radio[0].set_value("Overview").run()
    assert "recovered" not in at.session_state       # cleared on leaving the page
    from database.db import Database
    assert all("demo-key" not in e["message"] for e in Database().events())
