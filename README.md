# 🛡️ WiFiX AI

Defensive Wi-Fi security auditing with Python, Streamlit and scikit-learn.

> **Authorized use only.** Scan and test only what you own or have written permission to assess.
> See [SECURITY.md](SECURITY.md).

![Overview](screenshots/overview.png)

## Features
| Area | What it does |
|---|---|
| Discovery | SSID, BSSID, channel, band, signal, security (Windows `netsh`, Linux `nmcli`), auto-refresh |
| Passive beacons | Optional Scapy monitor-mode capture that also reports PMF and WPS (Linux, root) |
| Security audit | Rule-based scores for Open, WEP, WPA, WPA2, WPA3, TKIP, WPS, PMF; router self-check and port check |
| Password recovery | Your saved Windows profiles, your own router backups, router admin guide |
| WPA2 simulation | Real WPA2 key derivation, dictionary guessing against fake networks, resistance chart |
| Strength prediction | Class probabilities from both models and feature importance |
| Password analyzer | Pattern detection, entropy estimate, Decision Tree and Random Forest, generator |
| Audit lab | Password-guessing demonstration against simulated accounts only |
| Monitoring | ARP device inventory, new-AP and security-downgrade alerts, tamper-evident log |
| Assistant and reports | Offline knowledge-base answers, prioritised actions, PDF report |

## Quick start
Requires Python 3.10 or newer and an internet connection for the first install.

```bash
# Windows: double-click run_windows.bat
# Linux:
bash run_linux.sh
```
Open http://localhost:8501. The app starts in **Demo mode**, so no Wi-Fi adapter is needed.

## Screenshots
| Security audit | Password analyzer |
|---|---|
| ![Audit](screenshots/security_audit.png) | ![Password](screenshots/password_analyzer.png) |

![Security testing lab](screenshots/audit_lab.png)

| Password recovery | Strength prediction |
|---|---|
| ![Recovery](screenshots/password_recovery.png) | ![Prediction](screenshots/prediction.png) |

## Model results (held-out 20% of 6,000 synthetic samples)
| Model | Accuracy | Macro precision | Macro recall | Macro F1 |
|---|---|---|---|---|
| Decision Tree | 0.938 | 0.941 | 0.938 | 0.939 |
| Random Forest | 0.940 | 0.943 | 0.940 | 0.940 |

These measure agreement with a synthetic generator, **not** accuracy on real human passwords.

## Limitations
- Live Wi-Fi scanning, passive capture and ARP discovery depend on your hardware, drivers and
  privileges. They are not covered by automated tests against real radios (see docs/TESTING.md).
- The `netsh` parser expects English Windows. macOS supports Demo mode only for Wi-Fi scanning.
- The assistant is retrieval over a small knowledge base, not a language model.
- Scores are guidance, not certification.

## Documentation
[Install](docs/INSTALL.md) · [Windows](docs/WINDOWS.md) · [Linux](docs/LINUX.md) ·
[Architecture](docs/ARCHITECTURE.md) · [User manual](docs/USER_MANUAL.md) ·
[Password recovery](docs/RECOVERY.md) ·
[Methodology](docs/METHODOLOGY.md) · [Testing](docs/TESTING.md)

## License
MIT
