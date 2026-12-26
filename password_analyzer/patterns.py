"""Pattern detection and a guess-based entropy estimate (a small zxcvbn-style model).

The word lists are short and illustrative, so estimates are optimistic for
passwords built from words that are not listed here.
"""
import math
import re

COMMON_PASSWORDS = (
    "123456 password 123456789 12345678 12345 qwerty 1234567 111111 123123 abc123 password1 "
    "iloveyou admin welcome monkey dragon letmein football sunshine princess qwerty123 "
    "1q2w3e4r 000000 superman baseball master trustno1 passw0rd shadow 654321 michael "
    "pakistan123 internet wifi1234 password123 admin123 changeme default guest root "
    "welcome1 login starwars whatever freedom secret asdfghjkl zxcvbnm 1qaz2wsx "
    "11111111 88888888 00000000 87654321 1234567890 qwertyuiop").split()

WORDS = (
    "password pass word love wifi home house family network internet router admin user guest "
    "welcome hello dragon monkey tiger lion eagle horse dog cat summer winter spring autumn "
    "sun moon star sky blue red green black white gold silver apple banana mango orange "
    "coffee music river mountain ocean forest garden flower secret master super cyber "
    "secure safe lock key office school college student computer phone mobile game play "
    "king queen prince angel happy lucky magic power strong pakistan india london paris "
    "karachi lahore islamabad cricket football soccer mustang falcon phoenix shadow hunter "
    "ahmed ali khan john michael david sarah anna fatima hassan").split()

KEYBOARD_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm",
                 "1qaz2wsx3edc4rfv5tgb6yhn7ujm")
LEET = str.maketrans("@4301$5!7", "aaeolssit")


def charset_size(pw: str) -> int:
    size = 0
    if re.search(r"[a-z]", pw):
        size += 26
    if re.search(r"[A-Z]", pw):
        size += 26
    if re.search(r"\d", pw):
        size += 10
    if re.search(r"[^A-Za-z0-9]", pw):
        size += 33
    return size


def naive_entropy(pw: str) -> float:
    """length x log2(alphabet). Only valid for truly random passwords."""
    return len(pw) * math.log2(charset_size(pw)) if pw else 0.0


def _matches(pw: str) -> list:
    """All pattern matches as (start, end, kind, bits)."""
    low = pw.lower()
    leet = low.translate(LEET)
    found = []
    for i in range(len(pw)):
        for j in range(i + 3, len(pw) + 1):
            part, plain = low[i:j], leet[i:j]
            caps = 1 if pw[i:j] != part else 0
            if part in COMMON_PASSWORDS:
                found.append((i, j, "common password",
                              math.log2(COMMON_PASSWORDS.index(part) + 2) + caps))
            if part in WORDS:
                found.append((i, j, "dictionary word", math.log2(len(WORDS)) + caps + 1))
            elif plain in WORDS:
                found.append((i, j, "word with letter substitutions",
                              math.log2(len(WORDS)) + caps + 3))
            if any(part in row or part in row[::-1] for row in KEYBOARD_ROWS):
                found.append((i, j, "keyboard walk", math.log2(100) + math.log2(j - i)))
            steps = {ord(b) - ord(a) for a, b in zip(part, part[1:])}
            if steps in ({1}, {-1}):
                found.append((i, j, "sequence", math.log2(62) + math.log2(j - i)))
    for m in re.finditer(r"(.+?)\1{1,}", pw):
        if len(m.group(0)) >= 3:
            unit = m.group(1)
            bits = naive_entropy(unit) + math.log2(len(m.group(0)) / len(unit))
            found.append((m.start(), m.end(), "repeated characters", bits))
    for m in re.finditer(r"(?=((?:19|20)\d\d))", pw):
        found.append((m.start(), m.start() + 4, "year", math.log2(130)))
    return found


def estimate(pw: str) -> dict:
    """Cheapest way to build the password from patterns and random characters."""
    if not pw:
        return {"bits": 0.0, "patterns": []}
    per_char = math.log2(max(charset_size(pw), 10))
    by_end = {}
    for match in _matches(pw):
        by_end.setdefault(match[1], []).append(match)
    best = [(0.0, [])]
    for end in range(1, len(pw) + 1):
        option = (best[end - 1][0] + per_char, best[end - 1][1])
        for start, _, kind, bits in by_end.get(end, []):
            total = best[start][0] + bits + 1  # 1 bit for choosing a segment boundary
            if total < option[0]:
                option = (total, best[start][1] + [(kind, start, end)])
        best.append(option)
    bits, used = best[-1]
    if pw.lower() in COMMON_PASSWORDS:
        bits = min(bits, math.log2(COMMON_PASSWORDS.index(pw.lower()) + 2) + 1)
    return {"bits": round(min(bits, naive_entropy(pw) or bits), 1),
            "patterns": [{"type": k, "start": s, "length": e - s} for k, s, e in used]}
