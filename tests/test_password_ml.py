import pytest

from ai_engine import assistant
from ai_engine.dataset import generate
from ai_engine.model import StrengthModel
from config.validation import ValidationError
from password_analyzer.analyzer import analyze
from password_analyzer.features import FEATURE_NAMES, extract
from password_analyzer.generator import passphrase, random_password
from reports.pdf import build_report
from scanner import wifi
from security_auditor.auditor import audit_network


@pytest.fixture(scope="module")
def model():
    return StrengthModel()


@pytest.mark.parametrize("pw", ["password", "Password123", "P@ssw0rd!", "qwerty2024", "aaaaaaaaaaaaaaaa"])
def test_predictable_passwords_are_weak(pw, model):
    assert analyze(pw, model)["label"] == "Weak"


def test_generated_passwords_are_strong(model):
    for _ in range(20):
        for pw in (random_password(), passphrase()):
            assert 8 <= len(pw) <= 63
            assert analyze(pw, model)["label"] == "Strong", pw


def test_patterns_lower_entropy():
    result = analyze("Summer2024")
    assert result["pattern_bits"] < result["naive_bits"]
    assert result["reasons"]


@pytest.mark.parametrize("bad", ["", "x" * 129])
def test_input_limits(bad):
    with pytest.raises(ValidationError):
        analyze(bad)


def test_features_and_dataset():
    assert len(extract("abc123")) == len(FEATURE_NAMES)
    a, b = generate(50, seed=1), generate(50, seed=1)
    assert a.equals(b) and set(a.label) == {"Weak", "Medium", "Strong"}


def test_model_quality(model):
    for result in model.metrics()["models"].values():
        assert result["report"]["macro avg"]["f1-score"] > 0.8


def test_assistant():
    assert "SAE" in assistant.answer("what is WPA3?")
    assert "I can explain" in assistant.answer("banana bread recipe")


def test_pdf_handles_hostile_ssid():
    net = wifi.scan_demo()[1]
    net.ssid = "<font size=99>&evil"
    pdf = build_report([{"network": net.to_dict(), "result": audit_network(net)}])
    assert pdf.startswith(b"%PDF")
