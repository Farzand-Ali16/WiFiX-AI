"""Combines rules, the entropy estimate and the trained models."""
from config.validation import valid_password_input
from password_analyzer.patterns import COMMON_PASSWORDS, charset_size, estimate, naive_entropy

LABELS = ["Weak", "Medium", "Strong"]

ADVICE = {
    "common password": "It contains a password from common leaked-password lists.",
    "dictionary word": "Dictionary words are tried first by guessing tools.",
    "word with letter substitutions": "Swaps such as a->@ or o->0 are well known to attackers.",
    "keyboard walk": "Adjacent keyboard keys are a predictable pattern.",
    "sequence": "Sequences such as abc or 321 are predictable.",
    "repeated characters": "Repetition adds length without adding much strength.",
    "year": "Years and dates are easy to guess.",
}


def human_time(seconds: float) -> str:
    if seconds < 1:
        return "under a second"
    for limit, size, unit in ((60, 1, "seconds"), (3600, 60, "minutes"), (86400, 3600, "hours"),
                              (31557600, 86400, "days"), (31557600 * 1000, 31557600, "years")):
        if seconds < limit:
            text = f"{seconds / size:,.0f}"
            return f"{text} {unit[:-1] if text == '1' else unit}"
    return "more than 1,000 years"


def analyze(password: str, model=None) -> dict:
    """model: optional ai_engine.model.StrengthModel. The password is not stored."""
    pw = valid_password_input(password)
    est = estimate(pw)
    bits = est["bits"]
    rule_label = "Weak" if bits < 36 else "Medium" if bits < 60 else "Strong"

    predictions = model.predict(pw) if model else {}
    # Conservative verdict: the lowest of the rules and the Random Forest.
    candidates = [rule_label] + ([predictions["random_forest"]["label"]] if predictions else [])
    label = min(candidates, key=LABELS.index)
    if len(pw) < 8 or pw.lower() in COMMON_PASSWORDS:
        label = "Weak"

    reasons = list(dict.fromkeys(ADVICE[p["type"]] for p in est["patterns"]))
    if len(pw) < 8:
        reasons.insert(0, "Shorter than 8 characters, the WPA2/WPA3 minimum.")
    elif len(pw) < 14:
        reasons.append("Fewer than 14 characters. Longer is the most effective improvement.")
    if charset_size(pw) <= 26:
        reasons.append("Uses a single type of character.")

    suggestions = []
    if label != "Strong":
        suggestions = ["Use a random passphrase of 5+ words or 16+ random characters.",
                       "Generate it with a password manager and never reuse it."]
    return {
        "label": label, "rule_label": rule_label, "length": len(pw),
        "score": int(min(100, bits / 80 * 100)) if label != "Weak" else int(min(40, bits / 80 * 100)),
        "pattern_bits": bits, "naive_bits": round(naive_entropy(pw), 1),
        "patterns": est["patterns"], "reasons": reasons, "suggestions": suggestions,
        "predictions": predictions,
        # Average case is half the search space; 1e5/s is an illustrative WPA2 GPU-class rate.
        "offline_time": human_time(2 ** max(bits - 1, 0) / 1e5),
        "fast_hash_time": human_time(2 ** max(bits - 1, 0) / 1e10),
    }
