from scapy.all import Dot11, Dot11Beacon, Dot11Elt, RadioTap

from database.db import Database
from monitoring import monitor
from scanner import wifi
from scanner.beacon import parse_beacon
from scanner.models import Network, normalise_security
from security_auditor.auditor import ROUTER_CHECKLIST, audit_network, audit_router

NETSH = """
SSID 1 : Home
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:01
         Signal             : 88%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 36
    BSSID 2                 : aa:bb:cc:dd:ee:02
         Signal             : 40%
         Channel            : 6

SSID 2 :
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : aa:bb:cc:dd:ee:03
         Signal             : 20%
         Channel            : 11
"""


def test_parse_netsh():
    nets = wifi.parse_netsh(NETSH)
    assert [(n.ssid, n.band, n.security) for n in nets] == [
        ("Home", "5 GHz", "WPA2"), ("Home", "2.4 GHz", "WPA2"), ("<hidden>", "2.4 GHz", "Open")]


def test_parse_nmcli_with_escaped_colons():
    line = r"My\:Net:AA\:BB\:CC\:DD\:EE\:FF:149:5745 MHz:70:WPA2 WPA3:(none):pair_ccmp group_ccmp psk sae"
    net = wifi.parse_nmcli(line)[0]
    assert (net.ssid, net.band, net.security, net.encryption) == ("My:Net", "5 GHz", "WPA2/WPA3", "CCMP")


def test_security_names():
    assert normalise_security("WPA1 WPA2") == "WPA/WPA2"
    assert normalise_security("WPA3-Personal") == "WPA3"
    assert normalise_security("--") == "Open"


def test_passive_beacon_parsing():
    # RSN: CCMP, AKM = SAE, PMF required
    rsn = bytes.fromhex("0100000fac040100000fac040100000fac08c000")
    frame = (RadioTap() / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
             addr2="02:00:00:00:00:09", addr3="02:00:00:00:00:09")
             / Dot11Beacon(cap="ESS+privacy") / Dot11Elt(ID=0, info=b"Lab")
             / Dot11Elt(ID=3, info=b"\x24") / Dot11Elt(ID=48, info=rsn))
    net = parse_beacon(RadioTap(bytes(frame)))
    assert (net.ssid, net.channel, net.security, net.pmf, net.wps) == (
        "Lab", 36, "WPA3", "required", False)


def test_scores_rank_protocols():
    scores = [audit_network(n)["score"] for n in wifi.scan_demo()]
    by_name = dict(zip([n.ssid for n in wifi.scan_demo()], scores))
    assert by_name["HomeLab-Secure"] == 100
    assert by_name["OldPrinter-Net"] <= 10 and by_name["Lab-Guest-Open"] <= 10
    assert by_name["HomeLab-Transition"] > by_name["HomeLab-Family"] > by_name["Legacy-IoT"]


def test_router_checklist():
    assert audit_router({k: "Yes" for k in ROUTER_CHECKLIST})["score"] == 100
    assert audit_router({k: "No" for k in ROUTER_CHECKLIST})["score"] == 0
    assert 0 < audit_router({})["score"] < 100


def test_monitoring_flags_downgrade_and_twin(tmp_path):
    db = Database(tmp_path / "m.db")
    base = Network("Home", "02:00:00:00:00:01", 36, 80, "5 GHz", "WPA3")
    assert monitor.observe_networks(db, [base]) == []
    changed = Network("Home", base.bssid, 36, 80, "5 GHz", "Open")
    twin = Network("Home", "02:00:00:00:00:02", 36, 90, "5 GHz", "Open")
    assert [a[0] for a in monitor.observe_networks(db, [changed, twin])] == ["HIGH", "MEDIUM"]


def test_monitoring_new_device(tmp_path):
    db = Database(tmp_path / "d.db")
    first = {"ip": "192.168.1.2", "mac": "02:00:00:00:00:0A"}
    assert monitor.observe_devices(db, [first]) == []
    assert len(monitor.observe_devices(db, [first, {"ip": "192.168.1.3", "mac": "02:00:00:00:00:0B"}])) == 1
