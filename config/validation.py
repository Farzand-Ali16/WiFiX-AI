"""Validation and sanitisation helpers. Treat every external value as untrusted."""
import ipaddress
import re

from config.settings import MAX_LAN_PREFIX_HOSTS, MAX_PASSWORD_LENGTH

_MAC = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
_IFACE = re.compile(r"^[A-Za-z0-9_.\-]{1,32}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")

# RFC 1918 ranges only: home and office LANs.
_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


class ValidationError(ValueError):
    """Raised when user input is unsafe or malformed."""


def clean_text(value, limit: int = 64) -> str:
    """Strip control characters and truncate (SSIDs are attacker-controlled)."""
    return _CONTROL.sub("", str(value or ""))[:limit]


def valid_mac(value: str) -> str:
    value = (value or "").strip().replace("-", ":")
    if not _MAC.match(value):
        raise ValidationError("Invalid MAC/BSSID address.")
    return value.upper()


def valid_interface(value: str) -> str:
    value = (value or "").strip()
    if not _IFACE.match(value) or value.startswith("-"):
        raise ValidationError("Invalid interface name.")
    return value


def valid_password_input(value: str) -> str:
    if not value:
        raise ValidationError("Enter a password to analyse.")
    if len(value) > MAX_PASSWORD_LENGTH:
        raise ValidationError(f"Maximum length is {MAX_PASSWORD_LENGTH} characters.")
    return value


def _is_private(net) -> bool:
    return any(net.subnet_of(p) for p in _PRIVATE)


def valid_private_subnet(value: str) -> str:
    try:
        net = ipaddress.ip_network((value or "").strip(), strict=False)
    except ValueError as exc:
        raise ValidationError("Enter a subnet such as 192.168.1.0/24.") from exc
    if net.version != 4 or not _is_private(net):
        raise ValidationError("Only private (RFC 1918) IPv4 networks are allowed.")
    if net.num_addresses > MAX_LAN_PREFIX_HOSTS:
        raise ValidationError("Subnet too large: use /24 or smaller.")
    return str(net)


def valid_private_ip(value: str) -> str:
    try:
        ip = ipaddress.ip_address((value or "").strip())
    except ValueError as exc:
        raise ValidationError("Enter a valid IPv4 address.") from exc
    if ip.version != 4 or not _is_private(ipaddress.ip_network(f"{ip}/32")):
        raise ValidationError("Only private (RFC 1918) addresses can be checked.")
    return str(ip)


def csv_safe(value):
    """Neutralise spreadsheet formula injection in exported text."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value
