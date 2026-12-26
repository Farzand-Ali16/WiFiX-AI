"""Optional passive beacon analysis with Scapy (Linux, monitor mode, root).

Receive-only: this module never transmits. It reveals PMF and WPS status,
which the operating-system scanners do not report.
"""
from scapy.all import Dot11, Dot11Beacon, Dot11Elt, sniff  # type: ignore

from config.validation import clean_text, valid_interface
from scanner.models import Network, band_from_channel

RSN_OUI = b"\x00\x0f\xac"
MS_OUI = b"\x00\x50\xf2"


def parse_rsn(info: bytes) -> dict:
    """Decode the RSN information element (ciphers, AKM suites, PMF bits)."""
    result = {"ciphers": set(), "akms": set(), "pmf": "disabled"}
    pos = 2 + 4  # version, group cipher
    for field in ("ciphers", "akms"):
        if len(info) < pos + 2:
            return result
        count = int.from_bytes(info[pos:pos + 2], "little")
        pos += 2
        for _ in range(min(count, 16)):
            suite = info[pos:pos + 4]
            if len(suite) == 4 and suite[:3] == RSN_OUI:
                result[field].add(suite[3])
            pos += 4
    if len(info) >= pos + 2:
        caps = int.from_bytes(info[pos:pos + 2], "little")
        result["pmf"] = "required" if caps & 0x40 else "capable" if caps & 0x80 else "disabled"
    return result


def parse_beacon(packet):
    """Return a Network for a beacon frame, or None."""
    if not packet.haslayer(Dot11Beacon):
        return None
    ssid, channel, rsn, wpa1, wps = "", 0, None, False, False
    elt = packet.getlayer(Dot11Elt)
    while isinstance(elt, Dot11Elt):
        info = bytes(elt.info) if getattr(elt, "info", None) is not None else b""
        if elt.ID == 0:
            ssid = clean_text(info.decode("utf-8", errors="replace"))
        elif elt.ID == 3 and info:
            channel = info[0]
        elif elt.ID == 61 and info and not channel:
            channel = info[0]
        # Scapy exposes dedicated layers for some elements, so rebuild their body.
        body = bytes(elt)[2:2 + bytes(elt)[1]] if len(bytes(elt)) >= 2 else b""
        if elt.ID == 48:
            rsn = parse_rsn(body)
        elif elt.ID == 221 and body[:4] == MS_OUI + b"\x01":
            wpa1 = True
        elif elt.ID == 221 and body[:4] == MS_OUI + b"\x04":
            wps = True
        elt = elt.payload.getlayer(Dot11Elt)

    privacy = "privacy" in str(packet[Dot11Beacon].cap)
    security, encryption, auth, pmf = "Open", "None", "None", None
    if rsn:
        sae, psk = bool(rsn["akms"] & {8, 9}), bool(rsn["akms"] & {2, 4, 6})
        eap = bool(rsn["akms"] & {1, 3, 5, 11, 12})
        if 18 in rsn["akms"]:
            security, auth = "OWE", "None"
        elif sae:
            security, auth = ("WPA2/WPA3", "PSK/SAE") if psk else ("WPA3", "SAE")
        else:
            security = "WPA/WPA2" if wpa1 else "WPA2"
            auth = "802.1X" if eap else "PSK"
        encryption = "TKIP" if 2 in rsn["ciphers"] else "GCMP" if rsn["ciphers"] & {8, 9} else "CCMP"
        pmf = rsn["pmf"]
    elif wpa1:
        security, encryption, auth = "WPA", "TKIP", "PSK"
    elif privacy:
        security, encryption, auth = "WEP", "WEP", "Unknown"

    dbm = getattr(packet, "dBm_AntSignal", None)
    signal = max(0, min(100, 2 * (dbm + 100))) if isinstance(dbm, int) else 0
    return Network(ssid or "<hidden>", str(packet[Dot11].addr3).upper(), channel, signal,
                   band_from_channel(channel), security, encryption, auth, pmf, wps)


def sniff_beacons(interface: str, seconds: int = 15) -> list:
    found = {}

    def handle(pkt):
        net = parse_beacon(pkt)
        if net:
            found[net.bssid] = net

    sniff(iface=valid_interface(interface), prn=handle, store=False,
          timeout=max(1, min(int(seconds), 60)), monitor=True)
    return sorted(found.values(), key=lambda n: -n.signal)
