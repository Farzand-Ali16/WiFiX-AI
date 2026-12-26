"""Feature engineering shared by training and inference."""
import math
from collections import Counter

from password_analyzer.patterns import charset_size, estimate, naive_entropy

FEATURE_NAMES = [
    "length", "lowercase", "uppercase", "digits", "symbols", "classes", "unique_ratio",
    "shannon", "charset", "naive_bits", "pattern_bits", "pattern_count", "has_common",
    "has_word", "has_year", "longest_run", "bits_per_char",
]


def shannon(pw: str) -> float:
    counts = Counter(pw)
    return -sum(c / len(pw) * math.log2(c / len(pw)) for c in counts.values()) if pw else 0.0


def extract(pw: str) -> list:
    n = len(pw)
    lower = sum(c.islower() for c in pw)
    upper = sum(c.isupper() for c in pw)
    digits = sum(c.isdigit() for c in pw)
    symbols = n - lower - upper - digits
    est = estimate(pw)
    kinds = [p["type"] for p in est["patterns"]]
    run = longest = 0
    previous = None
    for ch in pw:
        run = run + 1 if ch == previous else 1
        longest, previous = max(longest, run), ch
    return [
        n, lower, upper, digits, symbols,
        sum(bool(x) for x in (lower, upper, digits, symbols)),
        len(set(pw)) / n if n else 0, shannon(pw), charset_size(pw), naive_entropy(pw),
        est["bits"], len(kinds), int("common password" in kinds),
        int(any("word" in k for k in kinds)), int("year" in kinds), longest,
        est["bits"] / n if n else 0,
    ]
