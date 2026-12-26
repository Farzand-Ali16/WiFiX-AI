"""Cryptographically secure password and passphrase generation."""
import secrets
import string

SYMBOLS = "!@#$%^&*-_=+?"
_CONSONANTS, _VOWELS = "bdfghjkmnprstvz", "aeiou"


def random_password(length: int = 20) -> str:
    length = max(12, min(int(length), 63))
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits, SYMBOLS]
    chars = [secrets.choice(p) for p in pools]
    chars += [secrets.choice("".join(pools)) for _ in range(length - len(pools))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _pseudo_word() -> str:
    """CVCVC word: about 16.9 bits each (15^3 x 5^2 combinations)."""
    pattern = (_CONSONANTS, _VOWELS, _CONSONANTS, _VOWELS, _CONSONANTS)
    return "".join(secrets.choice(p) for p in pattern)


def passphrase(words: int = 5) -> str:
    """Pronounceable passphrase that fits the 8-63 character WPA limit."""
    words = max(4, min(int(words), 8))
    return "-".join(_pseudo_word() for _ in range(words)) + str(secrets.randbelow(100))
