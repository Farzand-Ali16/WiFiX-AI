"""Read Wi-Fi profiles saved on THIS Windows computer using the built-in `netsh` tool.

One profile at a time, only after the caller confirms authorization. Nothing is
written to disk, the database or the log. Output parsing expects English Windows.
"""
import platform
import re
import subprocess


class RecoveryError(RuntimeError):
    pass


def is_supported() -> bool:
    return platform.system() == "Windows"


def _netsh(*args: str) -> str:
    if not is_supported():
        raise RecoveryError("Saved-profile recovery works only when the app runs on Windows.")
    try:
        res = subprocess.run(["netsh", "wlan", *args], capture_output=True, timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RecoveryError("Could not run netsh.") from exc
    out = res.stdout.decode("oem", errors="replace")
    if res.returncode != 0:
        raise RecoveryError("netsh failed. Check that the WLAN service is running and Wi-Fi exists.")
    return out


def parse_profile_names(output: str) -> list:
    names = re.findall(r"^\s*(?:All User Profile|Current User Profile)\s*:\s?(.*?)\r?$",
                       output, re.MULTILINE)
    return list(dict.fromkeys(n for n in names if n))


def parse_profile_detail(output: str) -> dict:
    def field(label):
        match = re.search(rf"^\s*{label}\s*:\s?(.*?)\r?$", output, re.MULTILINE)
        return match.group(1) if match else None

    return {"authentication": field("Authentication") or "Unknown",
            "key": field("Key Content"),
            "key_present": field("Security key") == "Present"}


def list_profiles(authorized: bool) -> list:
    if authorized is not True:
        raise PermissionError("Confirm that you are authorized first.")
    return parse_profile_names(_netsh("show", "profiles"))


def recover(name: str, authorized: bool) -> dict:
    """Return the saved key for a profile that exists on this computer."""
    if name not in list_profiles(authorized):
        raise RecoveryError("No saved profile with that name on this computer.")
    # Argument list, no shell: the profile name cannot inject commands.
    return parse_profile_detail(_netsh("show", "profile", f"name={name}", "key=clear"))
