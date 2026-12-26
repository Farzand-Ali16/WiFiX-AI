"""Authorised Password Audit Lab: a closed simulation.

Every account is synthetic and lives in memory. The lab deliberately has no way to
import hashes, handshakes, capture files or remote targets.
"""
import hashlib
import itertools
import secrets

from password_analyzer.generator import passphrase, random_password
from password_analyzer.patterns import COMMON_PASSWORDS, WORDS

ITERATIONS = 200  # intentionally tiny so the classroom demo runs quickly


def _hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)


class SimulatedAccount:
    """A fake account created by the lab. Only the salted hash is kept."""

    def __init__(self, name: str, category: str, password: str):
        self.name, self.category = name, category
        self.salt = secrets.token_bytes(16)
        self.digest = _hash(password, self.salt)

    def check(self, guess: str) -> bool:
        return secrets.compare_digest(_hash(guess, self.salt), self.digest)


def create_accounts() -> list:
    pick = secrets.choice
    samples = [
        ("common password", pick(COMMON_PASSWORDS[:30])),
        ("word + digits", pick(WORDS[:40]).capitalize() + str(secrets.randbelow(100))),
        ("word + year", pick(WORDS[:40]) + str(2000 + secrets.randbelow(27))),
        ("leet word", pick(["p@ssw0rd", "s3cur3!", "dr@g0n1", "w1f1!123"])),
        ("random passphrase", passphrase(5)),
        ("random 20 characters", random_password(20)),
    ]
    return [SimulatedAccount(f"sim-user-{i}", cat, pw) for i, (cat, pw) in enumerate(samples, 1)]


def candidates():
    """Guess order taught in the lab: common list, then mangled dictionary words."""
    yield from COMMON_PASSWORDS
    yield from ("p@ssw0rd", "s3cur3!", "dr@g0n1", "w1f1!123")
    suffixes = [""] + [str(n) for n in range(100)] + [str(y) for y in range(2000, 2027)] + ["123", "!"]
    for word, suffix in itertools.product(WORDS[:40], suffixes):
        yield word + suffix
        yield word.capitalize() + suffix


def audit(account: SimulatedAccount, budget: int = 5000) -> dict:
    if not isinstance(account, SimulatedAccount):
        raise TypeError("The lab only audits accounts it created itself.")
    budget = max(1, min(int(budget), 20000))
    attempts = 0
    for attempts, guess in enumerate(itertools.islice(candidates(), budget), 1):
        if account.check(guess):
            return {"account": account.name, "category": account.category,
                    "resisted": False, "attempts": attempts}
    return {"account": account.name, "category": account.category,
            "resisted": True, "attempts": attempts}
