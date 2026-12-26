import io
import tarfile

import pytest

from password_analyzer import wpa2_lab
from password_recovery import windows_profiles as win
from password_recovery.backup_parser import BackupError, parse_backup

OPENWRT = b"""
config wifi-device 'radio0'
    option channel '36'
config wifi-iface 'default'
    option ssid 'My Home'
    option encryption 'sae'
    option key 'example-pass-123'
"""
XML = b"""<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
<name>Lab</name><SSIDConfig><SSID><name>Lab</name></SSID></SSIDConfig>
<MSM><security><authEncryption><authentication>WPA2PSK</authentication></authEncryption>
<sharedKey><protected>false</protected><keyMaterial>lab-key-9876</keyMaterial></sharedKey>
</security></MSM></WLANProfile>"""


def test_windows_output_parsing():
    listing = "    All User Profile     : Home Net\r\n    All User Profile     : Cafe:2\r\n"
    assert win.parse_profile_names(listing) == ["Home Net", "Cafe:2"]
    detail = ("    Authentication         : WPA2-Personal\r\n"
              "    Security key           : Present\r\n    Key Content            : abc 123 xyz\r\n")
    assert win.parse_profile_detail(detail) == {
        "authentication": "WPA2-Personal", "key": "abc 123 xyz", "key_present": True}


def test_recovery_requires_authorization_and_known_profile(monkeypatch):
    with pytest.raises(PermissionError):
        win.list_profiles(False)
    calls = []

    def fake(*args):
        calls.append(args)
        return "    All User Profile     : Mine\n"

    monkeypatch.setattr(win, "_netsh", fake)
    with pytest.raises(win.RecoveryError):
        win.recover("NotSaved", True)
    assert all("key=clear" not in c for c in calls)


def test_backup_formats():
    assert parse_backup(OPENWRT) == [{"ssid": "My Home", "key": "example-pass-123", "security": "sae"}]
    assert parse_backup(XML)[0]["key"] == "lab-key-9876"
    assert parse_backup(b"ssid=Lab\nwpa=2\nwpa_passphrase=hostapd-pass\n")[0]["key"] == "hostapd-pass"
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo("etc/config/wireless")
        info.size = len(OPENWRT)
        archive.addfile(info, io.BytesIO(OPENWRT))
    assert parse_backup(buffer.getvalue())[0]["ssid"] == "My Home"


@pytest.mark.parametrize("bad", [b"", b"\x00\xff\xfe\x81 encrypted", b"\x1f\x8bjunk",
                                 b'<!DOCTYPE x [<!ENTITY a "b">]><WLANProfile/>', b"x" * (3 << 20)])
def test_backup_rejects_bad_input(bad):
    with pytest.raises(BackupError):
        parse_backup(bad)


def test_wpa2_key_derivation_matches_ieee_vector():
    assert wpa2_lab.derive_pmk("password", "IEEE").hex() == (
        "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e")


def test_wpa2_lab_weak_falls_strong_resists():
    networks = wpa2_lab.create_networks()
    results = [wpa2_lab.attack(n, 1500) for n in networks]
    assert [r["result"] for r in results] == ["Guessed"] * 3 + ["Resisted"] * 2
    with pytest.raises(TypeError):
        wpa2_lab.attack("deadbeef")
    with pytest.raises(ValueError):
        wpa2_lab.create_networks("short")
