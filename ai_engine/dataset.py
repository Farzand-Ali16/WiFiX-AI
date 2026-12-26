"""Synthetic password dataset. No real or leaked user credentials are used.

Labels come from the *recipe* that produced each password, not from the features.
Run: python -m ai_engine.dataset
"""
import random
import string

import pandas as pd

from config.settings import DATASET_DIR, RANDOM_SEED
from password_analyzer.patterns import COMMON_PASSWORDS, WORDS

SYMBOLS = "!@#$%^&*-_=+?"
ALNUM = string.ascii_letters + string.digits


def _rand(rng, alphabet, low, high):
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(low, high)))


def _weak(rng):
    word = rng.choice(WORDS)
    return rng.choice([
        lambda: rng.choice(COMMON_PASSWORDS),
        lambda: word + str(rng.randint(0, 999)),
        lambda: word.capitalize() + str(rng.randint(1970, 2026)),
        lambda: _rand(rng, string.digits, 6, 12),
        lambda: _rand(rng, string.ascii_lowercase, 4, 7),
        lambda: "qwertyuiop"[:rng.randint(5, 10)] + str(rng.randint(0, 99)),
        lambda: rng.choice(string.ascii_lowercase) * rng.randint(6, 14),
        lambda: _rand(rng, ALNUM, 6, 8),                  # overlaps with Medium
        lambda: word + rng.choice(WORDS),
    ])()


def _medium(rng):
    a, b = rng.choice(WORDS), rng.choice(WORDS)
    return rng.choice([
        lambda: a.capitalize() + rng.choice(SYMBOLS) + b + str(rng.randint(10, 999)),
        lambda: _rand(rng, ALNUM, 8, 13),                 # overlaps with Weak and Strong
        lambda: _rand(rng, string.ascii_lowercase, 9, 16),
        lambda: _rand(rng, ALNUM + SYMBOLS, 7, 11),
        lambda: "".join(rng.sample(WORDS, 3)),
        lambda: a.replace("a", "@").replace("o", "0").capitalize() + _rand(rng, ALNUM, 4, 5),
    ])()


def _strong(rng):
    cons, vow = "bdfghjkmnprstvz", "aeiou"

    def word():
        return "".join(rng.choice(p) for p in (cons, vow, cons, vow, cons))

    return rng.choice([
        lambda: _rand(rng, ALNUM + SYMBOLS, 10, 24),      # overlaps with Medium
        lambda: _rand(rng, ALNUM, 12, 24),
        lambda: "-".join(word() for _ in range(rng.randint(4, 6))),
        lambda: _rand(rng, string.ascii_lowercase, 14, 26),
        lambda: "".join(rng.sample(WORDS, 5)),
    ])()


def generate(per_class: int = 2000, seed: int = RANDOM_SEED) -> pd.DataFrame:
    """Deterministic for a given seed. These strings are for training only: never use them."""
    rng = random.Random(seed)
    rows, seen = [], set()
    for label, maker in (("Weak", _weak), ("Medium", _medium), ("Strong", _strong)):
        count = attempts = 0
        while count < per_class and attempts < per_class * 20:
            attempts += 1
            pw = maker(rng)
            if pw not in seen:
                seen.add(pw)
                rows.append((pw, label))
                count += 1
    rng.shuffle(rows)
    return pd.DataFrame(rows, columns=["password", "label"])


if __name__ == "__main__":
    DATASET_DIR.mkdir(exist_ok=True)
    frame = generate()
    frame.to_csv(DATASET_DIR / "synthetic_passwords.csv", index=False)
    print(frame.label.value_counts())
