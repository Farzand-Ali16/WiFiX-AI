# Testing

```bash
pip install -r requirements-dev.txt
python -m pytest
```
Last run during development: **63 passed** (Linux, Python 3.13).

| File | Covers |
|---|---|
| test_security.py | Input validation, consent enforcement, lab isolation, log tampering |
| test_scanner_auditor.py | netsh/nmcli/beacon parsers on fixtures, scoring, monitoring alerts |
| test_password_ml.py | Verdicts, generator, features, model quality, assistant, hostile SSID in PDF |
| test_recovery.py | Profile output parsing, consent, backup formats and hostile files, WPA2 vector and lab |
| test_app.py | Every page renders; password, lab, router and consent flows |

## Not verified automatically
These need real hardware and should be checked manually on your own equipment:

| Manual test | Expected |
|---|---|
| Live scan on Windows and Linux | Your access point appears with the correct band and security |
| Reveal a saved password on Windows | Matches the password you know |
| Passive capture | PMF/WPS match your router settings |
| ARP discovery | Matches the router's client list |
| Router port check | Matches enabled router services |
| run_windows.bat on a clean PC | Dashboard opens |
