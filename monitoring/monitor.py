"""Compares scans with the stored inventory and raises security events."""
from database.db import Database

STRENGTH = {"Open": 0, "WEP": 1, "OWE": 2, "WPA": 2, "WPA/WPA2": 3,
            "WPA2": 4, "WPA2/WPA3": 5, "WPA3": 6}


def observe_networks(db: Database, networks: list) -> list:
    """Record networks and return alerts. The first scan only builds the baseline."""
    known = db.inventory("network")
    ssids = {}
    for bssid, item in known.items():
        ssids.setdefault(item["ssid"], set()).add(bssid)
    alerts = []
    for net in networks:
        old = known.get(net.bssid)
        if old:
            if old["security"] != net.security:
                down = STRENGTH.get(net.security, 0) < STRENGTH.get(old["security"], 0)
                alerts.append(("HIGH" if down else "INFO",
                               f"{net.ssid} ({net.bssid}) security changed "
                               f"{old['security']} -> {net.security}"))
        elif known:
            if net.ssid != "<hidden>" and net.ssid in ssids:
                alerts.append(("MEDIUM", f"New access point for known SSID '{net.ssid}': {net.bssid}. "
                                         "Confirm it is yours (possible evil twin)."))
            else:
                alerts.append(("INFO", f"New network seen: {net.ssid} ({net.bssid})"))
        db.upsert_inventory("network", net.bssid, net.to_dict())
    for severity, message in alerts:
        db.log("monitoring", message, severity)
    return alerts


def observe_devices(db: Database, devices: list) -> list:
    known = db.inventory("device")
    alerts = []
    for dev in devices:
        if known and dev["mac"] not in known:
            alerts.append(("MEDIUM", f"Unrecognised device {dev['ip']} ({dev['mac']})"))
        db.upsert_inventory("device", dev["mac"], dev)
    for severity, message in alerts:
        db.log("devices", message, severity)
    return alerts
