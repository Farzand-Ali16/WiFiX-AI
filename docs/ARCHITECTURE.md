# Architecture

```mermaid
flowchart LR
  UI[app.py Streamlit] --> S[scanner]
  UI --> A[security_auditor]
  UI --> P[password_analyzer]
  UI --> M[monitoring]
  UI --> PR[password_recovery]
  UI --> R[reports]
  P --> ML[ai_engine models]
  UI --> AS[ai_engine assistant]
  M --> DB[(SQLite)]
  UI --> DB
  S --> OS[netsh / nmcli / Scapy]
```

| Package | Responsibility |
|---|---|
| `config` | Paths, constants, validation |
| `scanner` | OS scan parsers, passive beacon parser, ARP and port checks |
| `security_auditor` | Fixed rules and scoring |
| `password_analyzer` | Patterns, features, verdict, generator, simulated lab |
| `password_recovery` | Local Windows profile reader, backup parsers (in memory only) |
| `ai_engine` | Dataset, training, inference, offline assistant |
| `monitoring` | Baseline comparison and alerts |
| `database` | `audit_log` (hash chain), `audits`, `inventory` |
| `reports` | PDF generation |

## Design decisions
- **Demo data is isolated:** it never enters history or the monitoring baseline.
- **Consent is enforced in the library**, not only the UI: `scanner.lan` raises without it.
- **The lab accepts only `SimulatedAccount` objects**, with no import path for real hashes.
- **Untrusted text** (SSIDs) is control-stripped, shown as plain data, XML-escaped in PDFs and
  protected against spreadsheet formula injection.
- **No shell:** OS commands use fixed argument lists.
