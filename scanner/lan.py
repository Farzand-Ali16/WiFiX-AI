"""Device discovery and router exposure check on the user's own private LAN."""
import socket
from concurrent.futures import ThreadPoolExecutor

from config.settings import ROUTER_PORTS
from config.validation import valid_private_ip, valid_private_subnet


class AuthorizationError(PermissionError):
    pass


def _require(authorized: bool) -> None:
    if authorized is not True:
        raise AuthorizationError("Confirm that you are authorized to test this network first.")


def discover_devices(subnet: str, authorized: bool) -> list:
    """Standard ARP who-has requests. Needs root (Linux) or Npcap + Administrator (Windows)."""
    _require(authorized)
    subnet = valid_private_subnet(subnet)
    from scapy.all import ARP, Ether, srp  # imported lazily: slow and platform dependent

    answered, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet), timeout=2, verbose=False)
    return sorted(({"ip": r.psrc, "mac": r.hwsrc.upper()} for _, r in answered),
                  key=lambda d: tuple(int(p) for p in d["ip"].split(".")))


def _is_open(ip: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.8)
        return sock.connect_ex((ip, port)) == 0


def check_router(ip: str, authorized: bool) -> list:
    """TCP connect to a short, fixed list of management ports. No login is attempted."""
    _require(authorized)
    ip = valid_private_ip(ip)
    with ThreadPoolExecutor(max_workers=len(ROUTER_PORTS)) as pool:
        states = dict(zip(ROUTER_PORTS, pool.map(lambda p: _is_open(ip, p), ROUTER_PORTS)))
    return [{"port": port, "service": svc, "severity": sev, "advice": advice}
            for port, (svc, sev, advice) in ROUTER_PORTS.items() if states[port]]
