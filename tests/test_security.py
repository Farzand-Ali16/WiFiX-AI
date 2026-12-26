"""Safety controls: authorization, input validation, lab isolation, log integrity."""
import sqlite3

import pytest

from config.validation import (ValidationError, clean_text, csv_safe, valid_interface,
                               valid_mac, valid_private_ip, valid_private_subnet)
from database.db import Database
from password_analyzer import lab
from scanner import lan


@pytest.mark.parametrize("bad", ["8.8.8.0/24", "10.0.0.0/8", "127.0.0.0/24", "nonsense", ""])
def test_rejects_unsafe_subnets(bad):
    with pytest.raises(ValidationError):
        valid_private_subnet(bad)


def test_accepts_private_targets():
    assert valid_private_subnet("192.168.1.7/24") == "192.168.1.0/24"
    assert valid_private_ip("10.0.0.1") == "10.0.0.1"


@pytest.mark.parametrize("bad", ["1.1.1.1", "169.254.1.1", "::1", "router.local"])
def test_rejects_non_private_ip(bad):
    with pytest.raises(ValidationError):
        valid_private_ip(bad)


def test_text_and_identifier_validation():
    assert clean_text("a\x1b[31m\nb") == "a[31mb"
    assert csv_safe("=HYPERLINK(1)").startswith("'")
    assert valid_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    for bad in ("wlan0; rm -rf /", "-i", ""):
        with pytest.raises(ValidationError):
            valid_interface(bad)


@pytest.mark.parametrize("call", [lambda: lan.discover_devices("192.168.1.0/24", False),
                                  lambda: lan.check_router("192.168.1.1", False)])
def test_active_checks_require_authorization(call):
    with pytest.raises(lan.AuthorizationError):
        call()


def test_lab_refuses_external_targets():
    with pytest.raises(TypeError):
        lab.audit("5f4dcc3b5aa765d61d8327deb882cf99")


def test_lab_measures_resistance():
    weak = lab.SimulatedAccount("w", "common", "password")
    strong = lab.SimulatedAccount("s", "random", "Vq9#tLm2!xZr8@Pw")
    assert not lab.audit(weak, 200)["resisted"]
    assert lab.audit(strong, 200) == {"account": "s", "category": "random",
                                      "resisted": True, "attempts": 200}


def test_audit_log_detects_tampering(tmp_path):
    db = Database(tmp_path / "t.db")
    db.log("test", "one")
    db.log("test", "two")
    assert db.verify_log()
    with sqlite3.connect(tmp_path / "t.db") as con:
        con.execute("UPDATE audit_log SET message='edited' WHERE id=1")
    con.close()
    assert not db.verify_log()
