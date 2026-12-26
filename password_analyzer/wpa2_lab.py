"""WPA2-Personal dictionary-guessing simulation against synthetic accounts only.

Uses the real WPA2 key derivation, PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32), and
compares the derived key directly. A real attack would check a captured handshake;
this lab cannot import handshakes, keys, hashes or capture files.
"""
import hashlib
import secrets
import time

from password_analyzer.analyzer import analyze, human_time
from password_analyzer.generator import passphrase, random_password
from password_analyzer.lab import candidates as basic_candidates
from password_analyzer.patterns import COMMON_PASSWORDS, WORDS

MAX_BUDGET = 3000


def derive_pmk(password: str, ssid: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", password.encode(), ssid.encode(), 4096, 32)


class SimulatedNetwork:
    def __init__(self, ssid: str, category: str, password: str):
        if not 8 <= len(password) <= 63:
            raise ValueError("WPA2 passphrases are 8-63 characters.")
        report = analyze(password)
        self.ssid, self.category = ssid, category
        self.bits, self.label = report["pattern_bits"], report["label"]
        self.pmk = derive_pmk(password, ssid)


def create_networks(custom_password: str = "") -> list:
    pick = secrets.choice
    long_words = [w for w in WORDS[:40] if len(w) >= 5]
    samples = [
        ("common password", pick([p for p in COMMON_PASSWORDS[:30] if len(p) >= 8])),
        ("word + simple suffix", pick(long_words).capitalize() + "123!"[:3]),
        ("word + year", pick(long_words) + str(2020 + secrets.randbelow(7))),
        ("random passphrase", passphrase(5)),
        ("random 20 characters", random_password(20)),
    ]
    if custom_password:
        samples.append(("your test password", custom_password))
    return [SimulatedNetwork(f"SIM-WIFI-{i}", cat, pw) for i, (cat, pw) in enumerate(samples, 1)]


def dictionary():
    """Common passwords, then dictionary words with the most popular suffixes first."""
    seen = set()

    def ordered():
        yield from COMMON_PASSWORDS
        for suffix in ["", "1", "123", "!"] + [str(y) for y in range(2020, 2027)]:
            for word in WORDS[:40]:
                yield word + suffix
                yield word.capitalize() + suffix
        yield from basic_candidates()

    for guess in ordered():
        if 8 <= len(guess) <= 63 and guess not in seen:
            seen.add(guess)
            yield guess


def attack(network: SimulatedNetwork, budget: int = 1500) -> dict:
    if not isinstance(network, SimulatedNetwork):
        raise TypeError("The lab only tests networks it simulated itself.")
    budget = max(1, min(int(budget), MAX_BUDGET))
    attempts, found, start = 0, False, time.perf_counter()
    for guess in dictionary():
        attempts += 1
        if secrets.compare_digest(derive_pmk(guess, network.ssid), network.pmk):
            found = True
        if found or attempts >= budget:
            break
    seconds = time.perf_counter() - start
    return {"network": network.ssid, "password type": network.category,
            "verdict": network.label, "entropy bits": network.bits,
            "result": "Guessed" if found else "Resisted", "guesses": attempts,
            "seconds": round(seconds, 2),
            "est. time at 100k/s": human_time(2 ** max(network.bits - 1, 0) / 1e5)}
