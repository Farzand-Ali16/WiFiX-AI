"""Read Wi-Fi keys from a configuration backup the user exported from their own router or PC.

Supported: OpenWrt wireless config (or its .tar.gz backup), hostapd.conf, and Windows
WLAN profile XML. Encrypted or proprietary vendor backups are NOT decrypted.
Files are processed in memory and nothing is extracted to disk.
"""
import io
import re
import shlex
import tarfile
import xml.etree.ElementTree as ET
import zlib

from config.validation import clean_text

MAX_BYTES = 2 * 1024 * 1024
UNSUPPORTED = ("Unsupported or encrypted backup. Vendor backups are not decrypted: "
               "use your router's admin page instead.")


class BackupError(ValueError):
    pass


def _entry(ssid, key, security):
    return {"ssid": clean_text(ssid), "key": clean_text(key, 128), "security": clean_text(security)}


def parse_openwrt(text: str) -> list:
    entries, current = [], None
    for line in text.splitlines() + ["config end"]:
        try:
            parts = shlex.split(line, comments=True)
        except ValueError:
            continue
        if not parts:
            continue
        if parts[0] == "config":
            if current and current.get("ssid"):
                entries.append(_entry(current["ssid"], current.get("key", ""),
                                      current.get("encryption", "none")))
            current = {} if parts[1:2] == ["wifi-iface"] else None
        elif parts[0] == "option" and len(parts) >= 3 and current is not None:
            current[parts[1]] = parts[2]
    return entries


def parse_hostapd(text: str) -> list:
    values = dict(line.split("=", 1) for line in text.splitlines()
                  if "=" in line and not line.lstrip().startswith("#"))
    if "ssid" not in values:
        return []
    return [_entry(values["ssid"], values.get("wpa_passphrase", ""),
                   values.get("wpa_key_mgmt", "Open" if "wpa" not in values else "WPA"))]


def parse_windows_xml(text: str) -> list:
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise BackupError("XML with a DTD or entities is rejected.")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise BackupError("Invalid XML file.") from exc
    ns = {"w": "http://www.microsoft.com/networking/WLAN/profile/v1"}
    ssid = root.findtext(".//w:SSIDConfig/w:SSID/w:name", namespaces=ns)
    if not ssid:
        return []
    key = root.findtext(".//w:sharedKey/w:keyMaterial", "", ns)
    if root.findtext(".//w:sharedKey/w:protected", "false", ns) == "true":
        key = ""  # DPAPI-protected: not decrypted here
    return [_entry(ssid, key, root.findtext(".//w:authentication", "Unknown", ns))]


def _wireless_from_archive(data: bytes) -> str:
    try:
        # Bounded decompression guards against compression bombs.
        raw = zlib.decompressobj(31).decompress(data, 20 * 1024 * 1024)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member in archive:
                if member.isfile() and member.name.lstrip("./") == "etc/config/wireless":
                    if member.size > MAX_BYTES:
                        break
                    return archive.extractfile(member).read().decode("utf-8", errors="replace")
    except (zlib.error, tarfile.TarError, EOFError) as exc:
        raise BackupError("Could not read the archive.") from exc
    raise BackupError("No etc/config/wireless file found in the archive.")


def parse_backup(data: bytes) -> list:
    if not data or len(data) > MAX_BYTES:
        raise BackupError("File is empty or larger than 2 MB.")
    if data[:2] == b"\x1f\x8b":
        entries = parse_openwrt(_wireless_from_archive(data))
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise BackupError(UNSUPPORTED) from exc
        if "<WLANProfile" in text:
            entries = parse_windows_xml(text)
        elif "wifi-iface" in text:
            entries = parse_openwrt(text)
        else:
            entries = parse_hostapd(text)
    if not entries:
        raise BackupError(UNSUPPORTED)
    return entries
