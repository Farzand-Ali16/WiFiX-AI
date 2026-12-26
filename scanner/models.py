"""Data model for a discovered wireless network."""
from dataclasses import asdict, dataclass
from typing import Optional


def band_from_frequency(mhz: int) -> str:
    if 2400 <= mhz < 2500:
        return "2.4 GHz"
    if 4900 <= mhz < 5925:
        return "5 GHz"
    if 5925 <= mhz <= 7125:
        return "6 GHz"
    return "Unknown"


def band_from_channel(channel: int) -> str:
    """Fallback when the OS reports no frequency (6 GHz reuses channel numbers)."""
    if 1 <= channel <= 14:
        return "2.4 GHz"
    if 32 <= channel <= 177:
        return "5 GHz"
    return "Unknown"


@dataclass
class Network:
    ssid: str
    bssid: str
    channel: int
    signal: int                  # quality, 0-100
    band: str
    security: str                # Open, OWE, WEP, WPA, WPA2, WPA3, WPA2/WPA3, WPA/WPA2, Unknown
    encryption: str = "Unknown"  # CCMP, TKIP, WEP, None
    auth: str = "Unknown"        # PSK, SAE, 802.1X, None
    pmf: Optional[str] = None    # required / capable / disabled; None = not observable
    wps: Optional[bool] = None   # None = not observable

    def to_dict(self) -> dict:
        return asdict(self)


def normalise_security(text: str) -> str:
    t = (text or "").upper()
    if "OWE" in t:
        return "OWE"
    if "WEP" in t:
        return "WEP"
    wpa3 = "WPA3" in t or "SAE" in t
    wpa2 = "WPA2" in t or "RSN" in t
    wpa1 = "WPA1" in t or "WPA-" in t or t.split() == ["WPA"]
    if wpa3:
        return "WPA2/WPA3" if wpa2 else "WPA3"
    if wpa2:
        return "WPA/WPA2" if wpa1 else "WPA2"
    if wpa1:
        return "WPA"
    if t.strip() in ("", "--", "OPEN", "NONE"):
        return "Open"
    return "Unknown"
