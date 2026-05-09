import json
import os
from datetime import datetime


class RiskManager:
    def __init__(self, events_file='data/risk_events.json'):
        self.events_file = events_file
        self._ensure_data_directory()
        self._ensure_events_file()

    def _ensure_data_directory(self):
        os.makedirs('data', exist_ok=True)

    def _ensure_events_file(self):
        if not os.path.exists(self.events_file):
            with open(self.events_file, 'w', encoding='utf-8') as f:
                json.dump([], f, indent=2)

    def _read_events(self):
        try:
            with open(self.events_file, 'r', encoding='utf-8') as f:
                return json.load(f)
        except (json.JSONDecodeError, FileNotFoundError):
            return []

    def _write_events(self, events):
        with open(self.events_file, 'w', encoding='utf-8') as f:
            json.dump(events, f, indent=2)

    def record_event(self, event_type, severity, summary, details=None):
        events = self._read_events()
        event = {
            "id": f"risk-event-{len(events) + 1}",
            "event_type": event_type,
            "severity": severity,
            "summary": summary,
            "details": details or {},
            "timestamp": str(datetime.now())
        }
        events.append(event)
        events = events[-100:]
        self._write_events(events)
        return event

    def get_recent_events(self, limit=12):
        events = self._read_events()
        return sorted(events, key=lambda e: e.get("timestamp", ""), reverse=True)[:limit]

    def build_risk_overview(self, chain_valid, config_status, key_status, simulation_state, auth_state=None):
        risks = []
        auth_state = auth_state or {}

        if config_status.get("using_default_session_secret"):
            risks.append({
                "id": "R-001",
                "title": "Default Session Secret",
                "category": "Configuration",
                "severity": "high",
                "likelihood": 4,
                "impact": 5,
                "score": 20,
                "status": "open",
                "mitigation": "Set SESSION_SECRET in environment to a long random value."
            })
        else:
            risks.append({
                "id": "R-001",
                "title": "Default Session Secret",
                "category": "Configuration",
                "severity": "low",
                "likelihood": 1,
                "impact": 5,
                "score": 5,
                "status": "mitigated",
                "mitigation": "SESSION_SECRET is configured via environment."
            })

        if config_status.get("missing_pinata_config"):
            risks.append({
                "id": "R-002",
                "title": "Document Storage Credential Misconfiguration",
                "category": "Dependency",
                "severity": "medium",
                "likelihood": 3,
                "impact": 3,
                "score": 9,
                "status": "open",
                "mitigation": "Provide PINATA_JWT or PINATA_API_KEY and PINATA_SECRET_KEY via environment."
            })
        else:
            risks.append({
                "id": "R-002",
                "title": "Document Storage Credential Misconfiguration",
                "category": "Dependency",
                "severity": "low",
                "likelihood": 1,
                "impact": 3,
                "score": 3,
                "status": "mitigated",
                "mitigation": "Pinata credentials are configured securely in environment variables."
            })

        if key_status.get("encryption_configured") and key_status.get("plaintext_keys", 0) == 0:
            risks.append({
                "id": "R-003",
                "title": "Private Key Exposure At Rest",
                "category": "Cryptography",
                "severity": "low",
                "likelihood": 1,
                "impact": 5,
                "score": 5,
                "status": "mitigated",
                "mitigation": "Private keys are encrypted at rest with Fernet key protection."
            })
        else:
            risks.append({
                "id": "R-003",
                "title": "Private Key Exposure At Rest",
                "category": "Cryptography",
                "severity": "high",
                "likelihood": 4,
                "impact": 5,
                "score": 20,
                "status": "open",
                "mitigation": "Set KEY_ENCRYPTION_SECRET and re-encrypt existing keys."
            })

        if not chain_valid:
            risks.append({
                "id": "R-004",
                "title": "Blockchain Integrity Failure",
                "category": "Integrity",
                "severity": "critical",
                "likelihood": 3,
                "impact": 5,
                "score": 25,
                "status": "open",
                "mitigation": "Lock operations and investigate ledger tampering before proceeding."
            })
        else:
            risks.append({
                "id": "R-004",
                "title": "Blockchain Integrity Failure",
                "category": "Integrity",
                "severity": "low",
                "likelihood": 1,
                "impact": 5,
                "score": 5,
                "status": "mitigated",
                "mitigation": "Chain integrity checks are passing."
            })

        if simulation_state.get("last_tamper_detected"):
            risks.append({
                "id": "R-005",
                "title": "Tamper Attempt Activity",
                "category": "Threat",
                "severity": "medium",
                "likelihood": 3,
                "impact": 3,
                "score": 9,
                "status": "monitoring",
                "mitigation": "Tamper detection caught the attack; maintain active monitoring and alerts."
            })

        if auth_state.get("lockout_active"):
            risks.append({
                "id": "R-006",
                "title": "Account Breach / Brute-Force Attempts",
                "category": "Access Control",
                "severity": "high",
                "likelihood": 4,
                "impact": 4,
                "score": 16,
                "status": "open",
                "mitigation": "Temporary lockout is active. Reset credentials and investigate suspicious login sources."
            })
        else:
            risks.append({
                "id": "R-006",
                "title": "Account Breach / Brute-Force Attempts",
                "category": "Access Control",
                "severity": "low",
                "likelihood": 1,
                "impact": 4,
                "score": 4,
                "status": "mitigated",
                "mitigation": "No active brute-force signal; monitoring controls are in place."
            })

        total_risk = sum(r["score"] for r in risks)
        security_score = max(0, min(100, 100 - total_risk))

        severity_counts = {
            "critical": sum(1 for r in risks if r["severity"] == "critical"),
            "high": sum(1 for r in risks if r["severity"] == "high"),
            "medium": sum(1 for r in risks if r["severity"] == "medium"),
            "low": sum(1 for r in risks if r["severity"] == "low")
        }

        return {
            "security_score": security_score,
            "total_risk_score": total_risk,
            "severity_counts": severity_counts,
            "risks": risks
        }
