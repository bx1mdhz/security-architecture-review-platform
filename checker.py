"""Security Architecture Review Platform — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Each rule: id, title, severity, category, kind, key, values, good, fix.
# kind: eq / contains / missing / lt / gt (see _triggered).
RULES = [{'id': 'threat-model-current', 'title': 'Threat model is missing or outdated', 'severity': 'critical', 'category': 'design', 'kind': 'eq', 'key': 'threat_model_current', 'values': ['false'], 'good': 'true', 'fix': 'Set threat_model_current = true and verify it in your own configuration.'}, {'id': 'architecture-diagrams-current', 'title': 'Architecture / data-flow diagrams are outdated', 'severity': 'high', 'category': 'design', 'kind': 'eq', 'key': 'architecture_diagrams_current', 'values': ['false'], 'good': 'true', 'fix': 'Set architecture_diagrams_current = true and verify it in your own configuration.'}, {'id': 'trust-boundaries-documented', 'title': 'Trust boundaries are not documented', 'severity': 'high', 'category': 'design', 'kind': 'eq', 'key': 'trust_boundaries_documented', 'values': ['false'], 'good': 'true', 'fix': 'Set trust_boundaries_documented = true and verify it in your own configuration.'}, {'id': 'data-classification-done', 'title': 'Data classification is not done', 'severity': 'high', 'category': 'data', 'kind': 'eq', 'key': 'data_classification_done', 'values': ['false'], 'good': 'true', 'fix': 'Set data_classification_done = true and verify it in your own configuration.'}, {'id': 'sensitive-data-inventory-complete', 'title': 'Sensitive data inventory is incomplete', 'severity': 'critical', 'category': 'data', 'kind': 'eq', 'key': 'sensitive_data_inventory_complete', 'values': ['false'], 'good': 'true', 'fix': 'Set sensitive_data_inventory_complete = true and verify it in your own configuration.'}, {'id': 'encryption-in-transit-everywhere', 'title': 'Encryption in transit is not everywhere', 'severity': 'critical', 'category': 'crypto', 'kind': 'eq', 'key': 'encryption_in_transit_everywhere', 'values': ['false'], 'good': 'true', 'fix': 'Set encryption_in_transit_everywhere = true and verify it in your own configuration.'}, {'id': 'encryption-at-rest-everywhere', 'title': 'Encryption at rest is not everywhere', 'severity': 'high', 'category': 'crypto', 'kind': 'eq', 'key': 'encryption_at_rest_everywhere', 'values': ['false'], 'good': 'true', 'fix': 'Set encryption_at_rest_everywhere = true and verify it in your own configuration.'}, {'id': 'key-management-centralised', 'title': 'Keys are not managed centrally (KMS/HSM)', 'severity': 'high', 'category': 'crypto', 'kind': 'eq', 'key': 'key_management_centralised', 'values': ['false'], 'good': 'true', 'fix': 'Set key_management_centralised = true and verify it in your own configuration.'}, {'id': 'key-rotation-automated', 'title': 'Key rotation is not automated', 'severity': 'medium', 'category': 'crypto', 'kind': 'eq', 'key': 'key_rotation_automated', 'values': ['false'], 'good': 'true', 'fix': 'Set key_rotation_automated = true and verify it in your own configuration.'}, {'id': 'secrets-manager-used', 'title': 'No secrets manager is used', 'severity': 'critical', 'category': 'crypto', 'kind': 'eq', 'key': 'secrets_manager_used', 'values': ['false'], 'good': 'true', 'fix': 'Set secrets_manager_used = true and verify it in your own configuration.'}, {'id': 'sso-enforced', 'title': 'SSO is not enforced for staff', 'severity': 'high', 'category': 'identity', 'kind': 'eq', 'key': 'sso_enforced', 'values': ['false'], 'good': 'true', 'fix': 'Set sso_enforced = true and verify it in your own configuration.'}, {'id': 'mfa-enforced', 'title': 'MFA is not enforced', 'severity': 'critical', 'category': 'identity', 'kind': 'eq', 'key': 'mfa_enforced', 'values': ['false'], 'good': 'true', 'fix': 'Set mfa_enforced = true and verify it in your own configuration.'}, {'id': 'least-privilege-reviewed', 'title': 'Least privilege is not reviewed', 'severity': 'high', 'category': 'identity', 'kind': 'eq', 'key': 'least_privilege_reviewed', 'values': ['false'], 'good': 'true', 'fix': 'Set least_privilege_reviewed = true and verify it in your own configuration.'}, {'id': 'privileged-access-managed', 'title': 'Privileged access is not managed (PAM)', 'severity': 'high', 'category': 'identity', 'kind': 'eq', 'key': 'privileged_access_managed', 'values': ['false'], 'good': 'true', 'fix': 'Set privileged_access_managed = true and verify it in your own configuration.'}, {'id': 'service-accounts-inventoried', 'title': 'Service accounts are not inventoried', 'severity': 'medium', 'category': 'identity', 'kind': 'eq', 'key': 'service_accounts_inventoried', 'values': ['false'], 'good': 'true', 'fix': 'Set service_accounts_inventoried = true and verify it in your own configuration.'}, {'id': 'network-segmentation-designed', 'title': 'Network segmentation is not designed', 'severity': 'high', 'category': 'network', 'kind': 'eq', 'key': 'network_segmentation_designed', 'values': ['false'], 'good': 'true', 'fix': 'Set network_segmentation_designed = true and verify it in your own configuration.'}, {'id': 'zero-trust-principles-applied', 'title': 'Zero-trust principles are not applied', 'severity': 'medium', 'category': 'network', 'kind': 'eq', 'key': 'zero_trust_principles_applied', 'values': ['false'], 'good': 'true', 'fix': 'Set zero_trust_principles_applied = true and verify it in your own configuration.'}, {'id': 'public-endpoints-inventoried', 'title': 'Public endpoints are not inventoried', 'severity': 'high', 'category': 'network', 'kind': 'eq', 'key': 'public_endpoints_inventoried', 'values': ['false'], 'good': 'true', 'fix': 'Set public_endpoints_inventoried = true and verify it in your own configuration.'}, {'id': 'api-authentication-designed', 'title': 'API authentication design is weak', 'severity': 'critical', 'category': 'api', 'kind': 'eq', 'key': 'api_authentication_designed', 'values': ['false'], 'good': 'true', 'fix': 'Set api_authentication_designed = true and verify it in your own configuration.'}, {'id': 'api-rate-limiting-designed', 'title': 'API rate limiting is not designed', 'severity': 'medium', 'category': 'api', 'kind': 'eq', 'key': 'api_rate_limiting_designed', 'values': ['false'], 'good': 'true', 'fix': 'Set api_rate_limiting_designed = true and verify it in your own configuration.'}, {'id': 'input-validation-standard', 'title': 'No input-validation standard', 'severity': 'high', 'category': 'appsec', 'kind': 'eq', 'key': 'input_validation_standard', 'values': ['false'], 'good': 'true', 'fix': 'Set input_validation_standard = true and verify it in your own configuration.'}, {'id': 'secure-sdlc-followed', 'title': 'Secure SDLC is not followed', 'severity': 'high', 'category': 'appsec', 'kind': 'eq', 'key': 'secure_sdlc_followed', 'values': ['false'], 'good': 'true', 'fix': 'Set secure_sdlc_followed = true and verify it in your own configuration.'}, {'id': 'code-review-required', 'title': 'Security code review is not required', 'severity': 'medium', 'category': 'appsec', 'kind': 'eq', 'key': 'code_review_required', 'values': ['false'], 'good': 'true', 'fix': 'Set code_review_required = true and verify it in your own configuration.'}, {'id': 'dependency-scanning-in-ci', 'title': 'Dependency scanning is not in CI', 'severity': 'high', 'category': 'appsec', 'kind': 'eq', 'key': 'dependency_scanning_in_ci', 'values': ['false'], 'good': 'true', 'fix': 'Set dependency_scanning_in_ci = true and verify it in your own configuration.'}, {'id': 'sast-in-ci', 'title': 'SAST is not in CI', 'severity': 'medium', 'category': 'appsec', 'kind': 'eq', 'key': 'sast_in_ci', 'values': ['false'], 'good': 'true', 'fix': 'Set sast_in_ci = true and verify it in your own configuration.'}, {'id': 'container-image-scanning', 'title': 'Container images are not scanned', 'severity': 'high', 'category': 'cloud', 'kind': 'eq', 'key': 'container_image_scanning', 'values': ['false'], 'good': 'true', 'fix': 'Set container_image_scanning = true and verify it in your own configuration.'}, {'id': 'cloud-iam-reviewed', 'title': 'Cloud IAM is not reviewed', 'severity': 'critical', 'category': 'cloud', 'kind': 'eq', 'key': 'cloud_iam_reviewed', 'values': ['false'], 'good': 'true', 'fix': 'Set cloud_iam_reviewed = true and verify it in your own configuration.'}, {'id': 'cloud-logging-centralised', 'title': 'Cloud logging is not centralised', 'severity': 'high', 'category': 'logging', 'kind': 'eq', 'key': 'cloud_logging_centralised', 'values': ['false'], 'good': 'true', 'fix': 'Set cloud_logging_centralised = true and verify it in your own configuration.'}, {'id': 'siem-coverage-designed', 'title': 'SIEM coverage is not designed', 'severity': 'high', 'category': 'logging', 'kind': 'eq', 'key': 'siem_coverage_designed', 'values': ['false'], 'good': 'true', 'fix': 'Set siem_coverage_designed = true and verify it in your own configuration.'}, {'id': 'audit-logs-immutable', 'title': 'Audit logs are not immutable', 'severity': 'medium', 'category': 'logging', 'kind': 'eq', 'key': 'audit_logs_immutable', 'values': ['false'], 'good': 'true', 'fix': 'Set audit_logs_immutable = true and verify it in your own configuration.'}, {'id': 'backup-architecture-tested', 'title': 'Backup architecture is not restore-tested', 'severity': 'high', 'category': 'resilience', 'kind': 'eq', 'key': 'backup_architecture_tested', 'values': ['false'], 'good': 'true', 'fix': 'Set backup_architecture_tested = true and verify it in your own configuration.'}, {'id': 'disaster-recovery-plan-tested', 'title': 'DR plan is not tested', 'severity': 'high', 'category': 'resilience', 'kind': 'eq', 'key': 'disaster_recovery_plan_tested', 'values': ['false'], 'good': 'true', 'fix': 'Set disaster_recovery_plan_tested = true and verify it in your own configuration.'}, {'id': 'rto-rpo-defined', 'title': 'RTO/RPO are not defined', 'severity': 'medium', 'category': 'resilience', 'kind': 'eq', 'key': 'rto_rpo_defined', 'values': ['false'], 'good': 'true', 'fix': 'Set rto_rpo_defined = true and verify it in your own configuration.'}, {'id': 'single-points-of-failure-reviewed', 'title': 'Single points of failure are not reviewed', 'severity': 'medium', 'category': 'resilience', 'kind': 'eq', 'key': 'single_points_of_failure_reviewed', 'values': ['false'], 'good': 'true', 'fix': 'Set single_points_of_failure_reviewed = true and verify it in your own configuration.'}, {'id': 'vendor-risk-assessed', 'title': 'Vendor / third-party risk is not assessed', 'severity': 'high', 'category': 'third-party', 'kind': 'eq', 'key': 'vendor_risk_assessed', 'values': ['false'], 'good': 'true', 'fix': 'Set vendor_risk_assessed = true and verify it in your own configuration.'}, {'id': 'data-residency-checked', 'title': 'Data residency requirements are not checked', 'severity': 'medium', 'category': 'data', 'kind': 'eq', 'key': 'data_residency_checked', 'values': ['false'], 'good': 'true', 'fix': 'Set data_residency_checked = true and verify it in your own configuration.'}, {'id': 'privacy-by-design-reviewed', 'title': 'Privacy by design is not reviewed', 'severity': 'high', 'category': 'data', 'kind': 'eq', 'key': 'privacy_by_design_reviewed', 'values': ['false'], 'good': 'true', 'fix': 'Set privacy_by_design_reviewed = true and verify it in your own configuration.'}, {'id': 'retention-and-deletion-designed', 'title': 'Retention/deletion is not designed', 'severity': 'medium', 'category': 'data', 'kind': 'eq', 'key': 'retention_and_deletion_designed', 'values': ['false'], 'good': 'true', 'fix': 'Set retention_and_deletion_designed = true and verify it in your own configuration.'}, {'id': 'incident-response-integrated', 'title': 'Incident response is not integrated with design', 'severity': 'high', 'category': 'operations', 'kind': 'eq', 'key': 'incident_response_integrated', 'values': ['false'], 'good': 'true', 'fix': 'Set incident_response_integrated = true and verify it in your own configuration.'}, {'id': 'security-requirements-in-backlog', 'title': 'Security requirements are not in the backlog', 'severity': 'medium', 'category': 'design', 'kind': 'eq', 'key': 'security_requirements_in_backlog', 'values': ['false'], 'good': 'true', 'fix': 'Set security_requirements_in_backlog = true and verify it in your own configuration.'}, {'id': 'abuse-cases-documented', 'title': 'Abuse cases are not documented', 'severity': 'medium', 'category': 'design', 'kind': 'eq', 'key': 'abuse_cases_documented', 'values': ['false'], 'good': 'true', 'fix': 'Set abuse_cases_documented = true and verify it in your own configuration.'}, {'id': 'cryptography-reviewed-by-expert', 'title': 'Cryptography choices were not expert-reviewed', 'severity': 'medium', 'category': 'crypto', 'kind': 'eq', 'key': 'cryptography_reviewed_by_expert', 'values': ['false'], 'good': 'true', 'fix': 'Set cryptography_reviewed_by_expert = true and verify it in your own configuration.'}, {'id': 'session-management-designed', 'title': 'Session management design is weak', 'severity': 'high', 'category': 'identity', 'kind': 'eq', 'key': 'session_management_designed', 'values': ['false'], 'good': 'true', 'fix': 'Set session_management_designed = true and verify it in your own configuration.'}, {'id': 'tenant-isolation-designed', 'title': 'Tenant isolation is not designed/tested', 'severity': 'critical', 'category': 'design', 'kind': 'eq', 'key': 'tenant_isolation_designed', 'values': ['false'], 'good': 'true', 'fix': 'Set tenant_isolation_designed = true and verify it in your own configuration.'}, {'id': 'admin-plane-separated', 'title': 'Admin plane is not separated from data plane', 'severity': 'high', 'category': 'network', 'kind': 'eq', 'key': 'admin_plane_separated', 'values': ['false'], 'good': 'true', 'fix': 'Set admin_plane_separated = true and verify it in your own configuration.'}, {'id': 'logging-pii-redaction-designed', 'title': 'PII redaction in logs is not designed', 'severity': 'medium', 'category': 'logging', 'kind': 'eq', 'key': 'logging_pii_redaction_designed', 'values': ['false'], 'good': 'true', 'fix': 'Set logging_pii_redaction_designed = true and verify it in your own configuration.'}, {'id': 'security-testing-plan-exists', 'title': 'No security testing plan (pentest/red team)', 'severity': 'high', 'category': 'appsec', 'kind': 'eq', 'key': 'security_testing_plan_exists', 'values': ['false'], 'good': 'true', 'fix': 'Set security_testing_plan_exists = true and verify it in your own configuration.'}, {'id': 'exceptions-tracked-with-expiry', 'title': 'Architecture exceptions have no expiry tracking', 'severity': 'low', 'category': 'operations', 'kind': 'eq', 'key': 'exceptions_tracked_with_expiry', 'values': ['false'], 'good': 'true', 'fix': 'Set exceptions_tracked_with_expiry = true and verify it in your own configuration.'}, {'id': 'decisions-recorded-adrs', 'title': 'Security decisions are not recorded (ADRs)', 'severity': 'low', 'category': 'design', 'kind': 'eq', 'key': 'decisions_recorded_adrs', 'values': ['false'], 'good': 'true', 'fix': 'Set decisions_recorded_adrs = true and verify it in your own configuration.'}, {'id': 'review-cadence-scheduled', 'title': 'Architecture review cadence is not scheduled', 'severity': 'low', 'category': 'operations', 'kind': 'eq', 'key': 'review_cadence_scheduled', 'values': ['false'], 'good': 'true', 'fix': 'Set review_cadence_scheduled = true and verify it in your own configuration.'}]

def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-", "_")


def redact(text):
    """Redact secret-looking values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(
        r"(?i)\b([\w-]*(?:password|passwd|private_?key|preshared_?key|secret|"
        r"cookie|token|api_?key|credential|basic_auth)[\w-]*)\s*[=:]\s*\S+",
        r"\1=[REDACTED]", out)
    out = re.sub(r"[A-Za-z0-9+/]{40,}={0,2}", "[REDACTED]", out)
    return " ".join(out.split())[:220]


def parse(text):
    """Parse 'key = value' / 'key: value' / 'key value' lines into a dict."""
    data = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        line = line.split(" #", 1)[0].split(" ;", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line and "://" not in line:
            k, v = line.split(":", 1)
        else:
            parts = line.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        k = canon(k)
        v = v.strip().strip(",").strip('"').strip("'")
        if k:
            data.setdefault(k, []).append(v)
    return data


def _num(v):
    m = re.search(r"-?\d+(\.\d+)?", str(v).replace(",", ""))
    return float(m.group()) if m else None


def _triggered(rule, data):
    vals = data.get(canon(rule["key"]), [])
    kind = rule["kind"]
    targets = [str(t).lower() for t in rule["values"]]
    if kind == "missing":
        return not vals
    if kind == "missing_or_empty":
        return (not vals) or all(not v.strip() for v in vals)
    if kind == "present":
        return bool(vals)
    if kind == "duplicate":
        return len(vals) > 1
    if not vals:
        return False
    low = [v.lower().strip().strip('"').strip("'") for v in vals]
    if kind == "eq":
        return any(v in targets for v in low)
    if kind == "contains":
        return any(t in v for v in low for t in targets)
    if kind == "notin_contains":
        return not any(t in v for v in low for t in targets)
    if kind in ("lt", "gt"):
        lim = float(targets[0])
        for v in vals:
            n = _num(v)
            if n is None:
                continue
            if kind == "lt" and n < lim:
                return True
            if kind == "gt" and n > lim:
                return True
        return False
    return False


def audit_text(text, name="Audit"):
    """Audit config/posture text and return score, grade and findings."""
    text = text or ""
    data = parse(text)
    findings = []
    for rule in RULES:
        if _triggered(rule, data):
            vals = data.get(canon(rule["key"]), [])
            ev = f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id": rule["id"], "title": rule["title"],
                             "severity": rule["severity"], "category": rule["category"],
                             "fix": rule["fix"], "evidence": redact(ev)})
    if not text.strip():
        findings.append({"id": "empty-input", "title": "Empty input", "severity": "info",
                         "category": "input",
                         "fix": "Paste a config / answers to audit.", "evidence": ""})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    cats = {}
    for rule in RULES:
        cats.setdefault(rule["category"], {"total": 0, "failed": 0})
    for rule in RULES:
        cats[rule["category"]]["total"] += 1
    for f in findings:
        if f["category"] in cats:
            cats[f["category"]]["failed"] += 1
    for c in cats.values():
        c["score"] = round(100 * (c["total"] - c["failed"]) / c["total"]) if c["total"] else 100
    return {"name": name or "Audit", "score": score, "grade": grade,
            "findings": findings, "categories": cats,
            "summary": {"keys_found": len(data), "rules_checked": len(RULES),
                        "findings": len(findings)}}
