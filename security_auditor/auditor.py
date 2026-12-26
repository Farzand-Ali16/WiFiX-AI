"""Scores network and router configuration with transparent, fixed rules."""
from dataclasses import asdict, dataclass

from scanner.models import Network

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    recommendation: str
    penalty: int

    def to_dict(self) -> dict:
        return asdict(self)


# id: (severity, title, recommendation, penalty)
RULES = {
    "open": ("Critical", "Open network: no link encryption",
             "Enable WPA3-Personal, or WPA2-AES with a long passphrase.", 90),
    "wep": ("Critical", "WEP is broken and recoverable in minutes",
            "Replace WEP with WPA3 or WPA2-AES. Retire devices that only support WEP.", 90),
    "wpa1": ("High", "Original WPA is deprecated",
             "Set the router to WPA2-AES or WPA3 only.", 55),
    "mixed_wpa": ("High", "WPA/WPA2 mixed mode allows the deprecated protocol",
                  "Disable WPA (version 1) compatibility.", 30),
    "tkip": ("High", "TKIP cipher is enabled", "Select AES/CCMP only.", 20),
    "wpa2": ("Low", "WPA2-Personal permits offline passphrase guessing after a captured handshake",
             "Use WPA3-SAE if devices support it, and a passphrase of 16+ characters.", 15),
    "transition": ("Low", "WPA2/WPA3 transition mode still accepts WPA2 clients",
                   "Move to WPA3-only once every device supports it.", 8),
    "owe": ("Low", "Enhanced Open encrypts traffic but does not authenticate users",
            "Use WPA3-Personal for private networks.", 30),
    "unknown": ("Medium", "Security protocol could not be identified",
                "Verify the setting in the router's admin page.", 40),
    "pmf_off": ("Medium", "Protected Management Frames are disabled",
                "Enable PMF (802.11w) to resist forged disconnect frames.", 8),
    "wps": ("High", "WPS is enabled", "Disable Wi-Fi Protected Setup, especially PIN mode.", 20),
    "default_ssid": ("Low", "Network name looks like a factory default",
                     "Rename it, and confirm the default passwords were changed.", 5),
}

DEFAULT_SSID_PREFIXES = ("tp-link", "tplink", "d-link", "dlink", "netgear", "linksys",
                         "tenda", "huawei", "zte", "asus", "default", "ptcl")

# Self-assessment for settings that cannot be observed over the air.
ROUTER_CHECKLIST = {
    "admin_password": ("Is the default router admin password changed?", "Critical",
                       "Set a unique admin password.", 30),
    "firmware": ("Is the router firmware up to date?", "High",
                 "Install the latest firmware and enable automatic updates.", 20),
    "remote_admin": ("Is remote (internet-side) administration disabled?", "High",
                     "Turn off remote management.", 20),
    "wps_off": ("Is WPS disabled?", "High", "Disable WPS.", 15),
    "upnp": ("Is UPnP disabled?", "Medium", "Disable UPnP unless a device needs it.", 10),
    "guest": ("Are guests and IoT devices on an isolated network?", "Medium",
              "Create a guest/IoT SSID with client isolation.", 10),
    "firewall": ("Is the router firewall enabled?", "High", "Enable the firewall.", 15),
}


def _finding(key: str) -> Finding:
    return Finding(key, *RULES[key])


def grade(score: int) -> str:
    return ("A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60
            else "D" if score >= 40 else "F")


def audit_network(net: Network) -> dict:
    keys = []
    primary = {"Open": "open", "WEP": "wep", "WPA": "wpa1", "WPA/WPA2": "mixed_wpa",
               "WPA2": "wpa2", "WPA2/WPA3": "transition", "OWE": "owe", "Unknown": "unknown"}
    if net.security in primary:
        keys.append(primary[net.security])
    if net.security == "WPA/WPA2":
        keys.append("wpa2")
    if net.encryption == "TKIP":
        keys.append("tkip")
    if net.pmf == "disabled" and net.security not in ("Open", "WEP", "WPA"):
        keys.append("pmf_off")
    if net.wps:
        keys.append("wps")
    if net.ssid.lower().startswith(DEFAULT_SSID_PREFIXES):
        keys.append("default_ssid")

    findings = sorted((_finding(k) for k in keys), key=lambda f: SEVERITY_ORDER[f.severity])
    score = max(0, 100 - sum(f.penalty for f in findings))
    unverified = [name for name, value in (("PMF", net.pmf), ("WPS", net.wps)) if value is None]
    return {"score": score, "grade": grade(score), "unverified": unverified,
            "findings": [f.to_dict() for f in findings]}


def audit_router(answers: dict) -> dict:
    """answers: {key: 'Yes' | 'No' | 'Not sure'}. 'Yes' is always the safe answer."""
    findings, total = [], 0
    for key, (question, severity, advice, penalty) in ROUTER_CHECKLIST.items():
        answer = answers.get(key, "Not sure")
        if answer == "Yes":
            continue
        cost = penalty if answer == "No" else penalty // 2
        total += cost
        title = question if answer == "No" else f"Unverified: {question}"
        findings.append(Finding(key, severity, title, advice, cost).to_dict())
    score = max(0, 100 - total)
    findings.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])
    return {"score": score, "grade": grade(score), "findings": findings}
