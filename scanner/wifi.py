"""Wi-Fi discovery through the operating system (Windows netsh, Linux NetworkManager).

Both tools only list what access points already broadcast. No frames are injected.
"""
import json
import platform
import re
import shutil
import subprocess

from config.settings import DATASET_DIR
from config.validation import clean_text
from scanner.models import Network, band_from_channel, band_from_frequency, normalise_security


class ScanError(RuntimeError):
    pass


def _run(cmd: list) -> str:
    if not shutil.which(cmd[0]):
        raise ScanError(f"'{cmd[0]}' is not available on this system.")
    try:
        res = subprocess.run(cmd, capture_output=True, timeout=30, check=False)
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise ScanError(f"Scan failed: {exc}") from exc
    out = res.stdout.decode("utf-8", errors="replace")
    if res.returncode != 0:
        detail = (res.stderr.decode(errors="replace") or out).strip()[:300]
        raise ScanError(f"Scan failed: {detail}")
    return out


def _split_terse(line: str) -> list:
    """Split `nmcli -t` output, honouring backslash-escaped colons."""
    return [re.sub(r"\\(.)", r"\1", f) for f in re.split(r"(?<!\\):", line)]


def parse_nmcli(output: str) -> list:
    """Fields: SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS"""
    networks = []
    for line in output.splitlines():
        f = _split_terse(line)
        if len(f) < 8:
            continue
        ssid, bssid, chan, freq, signal, sec, wpa_flags, rsn_flags = f[:8]
        try:
            channel, mhz, quality = int(chan), int(freq.split()[0]), int(signal)
        except (ValueError, IndexError):
            continue
        security = normalise_security(sec)
        flags = f"{wpa_flags} {rsn_flags}".lower()
        if security == "WEP":
            enc = "WEP"
        elif security == "Open":
            enc = "None"
        elif "tkip" in flags:
            enc = "TKIP"
        elif "ccmp" in flags:
            enc = "CCMP"
        else:
            enc = "Unknown"
        auth = ("802.1X" if "802.1X" in sec else "SAE" if security == "WPA3"
                else "PSK/SAE" if security == "WPA2/WPA3" else "PSK" if "psk" in flags
                else "None" if security == "Open" else "Unknown")
        networks.append(Network(clean_text(ssid) or "<hidden>", bssid.upper(), channel, quality,
                                band_from_frequency(mhz), security, enc, auth))
    return networks


def parse_netsh(output: str) -> list:
    """Parse `netsh wlan show networks mode=bssid` (English Windows)."""
    networks, ssid, auth_text, enc, current = [], "", "", "", None

    def flush():
        if current:
            security = normalise_security(auth_text)
            auth = ("802.1X" if "Enterprise" in auth_text else "SAE" if security == "WPA3"
                    else "PSK" if "Personal" in auth_text else "None" if security == "Open" else "Unknown")
            encryption = {"CCMP": "CCMP", "TKIP": "TKIP", "WEP": "WEP", "NONE": "None",
                          "GCMP": "GCMP"}.get(enc.upper(), "Unknown")
            band = current.get("band") or band_from_channel(current.get("channel", 0))
            networks.append(Network(ssid or "<hidden>", current["bssid"], current.get("channel", 0),
                                    current.get("signal", 0), band, security, encryption, auth))

    for raw in output.splitlines():
        if ":" not in raw:
            continue
        key, value = (part.strip() for part in raw.split(":", 1))
        if re.fullmatch(r"SSID \d+", key):
            flush()
            current, ssid, auth_text, enc = None, clean_text(value), "", ""
        elif key == "Authentication":
            auth_text = value
        elif key == "Encryption":
            enc = value
        elif re.fullmatch(r"BSSID \d+", key):
            flush()
            current = {"bssid": value.upper()}
        elif current is not None:
            if key == "Signal":
                current["signal"] = int(value.rstrip("%") or 0)
            elif key == "Channel" and value.isdigit():
                current["channel"] = int(value)
            elif key == "Band":
                current["band"] = value
    flush()
    return networks


def scan_live() -> list:
    system = platform.system()
    if system == "Windows":
        networks = parse_netsh(_run(["netsh", "wlan", "show", "networks", "mode=bssid"]))
    elif system == "Linux":
        networks = parse_nmcli(_run([
            "nmcli", "-t", "-f", "SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS",
            "device", "wifi", "list", "--rescan", "yes"]))
    else:
        raise ScanError("Live scanning supports Windows and Linux. Use Demo mode on this system.")
    if not networks:
        raise ScanError("No networks returned. Check that Wi-Fi is on (and on Windows, "
                        "that Location services are enabled).")
    return sorted(networks, key=lambda n: -n.signal)


def scan_demo() -> list:
    data = json.loads((DATASET_DIR / "sample_networks.json").read_text(encoding="utf-8"))
    return [Network(**item) for item in data]
