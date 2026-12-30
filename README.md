# Security Architecture Review Platform

Big offline security architecture review platform: threat modelling, identity, crypto, network, API/appsec, cloud, logging, resilience and privacy — with dashboard, history, roadmap and reports.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --demo mixed
python cli.py --file my-config.txt --out report.md
python cli.py --text "threat_model_current = false" --no-save
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (50)

- [critical] Threat model is missing or outdated (design)
- [high] Architecture / data-flow diagrams are outdated (design)
- [high] Trust boundaries are not documented (design)
- [high] Data classification is not done (data)
- [critical] Sensitive data inventory is incomplete (data)
- [critical] Encryption in transit is not everywhere (crypto)
- [high] Encryption at rest is not everywhere (crypto)
- [high] Keys are not managed centrally (KMS/HSM) (crypto)
- [medium] Key rotation is not automated (crypto)
- [critical] No secrets manager is used (crypto)
- [high] SSO is not enforced for staff (identity)
- [critical] MFA is not enforced (identity)
- [high] Least privilege is not reviewed (identity)
- [high] Privileged access is not managed (PAM) (identity)
- [medium] Service accounts are not inventoried (identity)
- [high] Network segmentation is not designed (network)
- [medium] Zero-trust principles are not applied (network)
- [high] Public endpoints are not inventoried (network)
- [critical] API authentication design is weak (api)
- [medium] API rate limiting is not designed (api)
- [high] No input-validation standard (appsec)
- [high] Secure SDLC is not followed (appsec)
- [medium] Security code review is not required (appsec)
- [high] Dependency scanning is not in CI (appsec)
- [medium] SAST is not in CI (appsec)
- [high] Container images are not scanned (cloud)
- [critical] Cloud IAM is not reviewed (cloud)
- [high] Cloud logging is not centralised (logging)
- [high] SIEM coverage is not designed (logging)
- [medium] Audit logs are not immutable (logging)
- [high] Backup architecture is not restore-tested (resilience)
- [high] DR plan is not tested (resilience)
- [medium] RTO/RPO are not defined (resilience)
- [medium] Single points of failure are not reviewed (resilience)
- [high] Vendor / third-party risk is not assessed (third-party)
- [medium] Data residency requirements are not checked (data)
- [high] Privacy by design is not reviewed (data)
- [medium] Retention/deletion is not designed (data)
- [high] Incident response is not integrated with design (operations)
- [medium] Security requirements are not in the backlog (design)
- [medium] Abuse cases are not documented (design)
- [medium] Cryptography choices were not expert-reviewed (crypto)
- [high] Session management design is weak (identity)
- [critical] Tenant isolation is not designed/tested (design)
- [high] Admin plane is not separated from data plane (network)
- [medium] PII redaction in logs is not designed (logging)
- [high] No security testing plan (pentest/red team) (appsec)
- [low] Architecture exceptions have no expiry tracking (operations)
- [low] Security decisions are not recorded (ADRs) (design)
- [low] Architecture review cadence is not scheduled (operations)

## License

MIT — see [LICENSE](LICENSE).
