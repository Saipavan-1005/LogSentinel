# LogSentinel — Phase 1

Defensive access-log analysis for Apache and Nginx Common/Combined formats. Findings indicate suspicious requests, not confirmed exploitation.

## Setup
Python 3.11+ recommended.

```sh
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
python -m pip install -r requirements.txt
python -m logsentinel.cli samples/access.log
python -m pytest -q
```

Export JSON Lines: `python -m logsentinel.cli samples/access.log > findings.jsonl`.
Summary is written to stderr. Input is read in bounded 64 KiB chunks; oversized or malformed lines are counted and skipped. Output evidence may contain secrets: keep it local and do not commit real logs or findings.

## Rules
Edit trusted local `config/rules.yaml`. Each rule contains an ID, category key, severity, field (`path` or `target`), regex pattern, description and remediation. Categories are defined separately in `config/owasp.yaml`. Patterns are case-insensitive and evaluated against original and up to twice URL-decoded values, with a per-search timeout. Do not accept untrusted rule files.

| Rule | Category | Indicator |
|---|---|---|
| LS-001 | A01 | Path traversal |
| LS-002 | A03 | SQL injection |
| LS-003 | A05 | Sensitive file probing |

## Validation
Ten labeled synthetic requests using documentation IP addresses: five expected rule matches and five benign requests. All 12 pytest cases passed in the build environment. On this small fixture, TP=5, FP=0, FN=0 (100% precision and recall); this is not a real-world benchmark.

## Limitations
Only standard IP-based access log formats with conventional HTTP request lines are supported. Custom formats and request bodies are not supported. Rules are heuristic and incomplete. Regex timeouts are counted, not treated as clean results. Raw evidence is not redacted. The CLI is local only; API, persistent storage, authentication, dashboard, full OWASP coverage and deployment security are future phases.
