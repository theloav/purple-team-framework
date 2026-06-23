from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from ptf.core.models import (
    CoverageReport,
    OperationResult,
    TacticCoverage,
    TechniqueResult,
)

logger = logging.getLogger(__name__)

# fmt: off
ATTCK_MATRIX: dict[str, dict] = {
    # Initial Access
    "T1566.001": {"name": "Spearphishing Attachment",          "tactic": "Initial Access"},
    "T1566.002": {"name": "Spearphishing Link",                "tactic": "Initial Access"},
    "T1566.003": {"name": "Spearphishing via Service",         "tactic": "Initial Access"},
    "T1078":     {"name": "Valid Accounts",                    "tactic": "Initial Access"},
    "T1078.001": {"name": "Default Accounts",                  "tactic": "Initial Access"},
    "T1078.002": {"name": "Domain Accounts",                   "tactic": "Initial Access"},
    "T1190":     {"name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    "T1133":     {"name": "External Remote Services",          "tactic": "Initial Access"},
    "T1200":     {"name": "Hardware Additions",                "tactic": "Initial Access"},
    # Execution
    "T1059.001": {"name": "PowerShell",                        "tactic": "Execution"},
    "T1059.002": {"name": "AppleScript",                       "tactic": "Execution"},
    "T1059.003": {"name": "Windows Command Shell",             "tactic": "Execution"},
    "T1059.005": {"name": "Visual Basic",                      "tactic": "Execution"},
    "T1059.006": {"name": "Python",                            "tactic": "Execution"},
    "T1059.007": {"name": "JavaScript",                        "tactic": "Execution"},
    "T1053.005": {"name": "Scheduled Task",                    "tactic": "Execution"},
    "T1204.001": {"name": "Malicious Link",                    "tactic": "Execution"},
    "T1204.002": {"name": "Malicious File",                    "tactic": "Execution"},
    "T1106":     {"name": "Native API",                        "tactic": "Execution"},
    "T1569.002": {"name": "Service Execution",                 "tactic": "Execution"},
    # Persistence
    "T1547.001": {"name": "Registry Run Keys / Startup Folder","tactic": "Persistence"},
    "T1547.009": {"name": "Shortcut Modification",             "tactic": "Persistence"},
    "T1053.002": {"name": "At (Windows)",                      "tactic": "Persistence"},
    "T1136.001": {"name": "Local Account",                     "tactic": "Persistence"},
    "T1543.003": {"name": "Windows Service",                   "tactic": "Persistence"},
    "T1574.002": {"name": "DLL Side-Loading",                  "tactic": "Persistence"},
    "T1197":     {"name": "BITS Jobs",                         "tactic": "Persistence"},
    "T1505.003": {"name": "Web Shell",                         "tactic": "Persistence"},
    # Privilege Escalation
    "T1055.001": {"name": "DLL Injection",                     "tactic": "Privilege Escalation"},
    "T1055.012": {"name": "Process Hollowing",                 "tactic": "Privilege Escalation"},
    "T1548.002": {"name": "Bypass UAC",                        "tactic": "Privilege Escalation"},
    "T1134.001": {"name": "Token Impersonation",               "tactic": "Privilege Escalation"},
    "T1068":     {"name": "Exploitation for Privilege Escalation","tactic": "Privilege Escalation"},
    "T1611":     {"name": "Escape to Host",                    "tactic": "Privilege Escalation"},
    # Defense Evasion
    "T1070.001": {"name": "Clear Windows Event Logs",          "tactic": "Defense Evasion"},
    "T1070.004": {"name": "File Deletion",                     "tactic": "Defense Evasion"},
    "T1112":     {"name": "Modify Registry",                   "tactic": "Defense Evasion"},
    "T1027":     {"name": "Obfuscated Files or Information",   "tactic": "Defense Evasion"},
    "T1027.002": {"name": "Software Packing",                  "tactic": "Defense Evasion"},
    "T1036.005": {"name": "Match Legitimate Name or Location", "tactic": "Defense Evasion"},
    "T1218.011": {"name": "Rundll32",                          "tactic": "Defense Evasion"},
    "T1562.001": {"name": "Disable or Modify Tools",           "tactic": "Defense Evasion"},
    "T1564.001": {"name": "Hidden Files and Directories",      "tactic": "Defense Evasion"},
    "T1055":     {"name": "Process Injection",                 "tactic": "Defense Evasion"},
    # Credential Access
    "T1003.001": {"name": "LSASS Memory",                      "tactic": "Credential Access"},
    "T1003.002": {"name": "Security Account Manager",          "tactic": "Credential Access"},
    "T1003.003": {"name": "NTDS",                              "tactic": "Credential Access"},
    "T1110.001": {"name": "Password Guessing",                 "tactic": "Credential Access"},
    "T1110.003": {"name": "Password Spraying",                 "tactic": "Credential Access"},
    "T1555.003": {"name": "Credentials from Web Browsers",     "tactic": "Credential Access"},
    "T1558.003": {"name": "Kerberoasting",                     "tactic": "Credential Access"},
    "T1040":     {"name": "Network Sniffing",                  "tactic": "Credential Access"},
    # Discovery
    "T1082":     {"name": "System Information Discovery",      "tactic": "Discovery"},
    "T1083":     {"name": "File and Directory Discovery",      "tactic": "Discovery"},
    "T1057":     {"name": "Process Discovery",                 "tactic": "Discovery"},
    "T1049":     {"name": "System Network Connections Discovery","tactic": "Discovery"},
    "T1016":     {"name": "System Network Configuration Discovery","tactic": "Discovery"},
    "T1033":     {"name": "System Owner/User Discovery",       "tactic": "Discovery"},
    "T1069.002": {"name": "Domain Groups",                     "tactic": "Discovery"},
    "T1018":     {"name": "Remote System Discovery",           "tactic": "Discovery"},
    # Lateral Movement
    "T1021.001": {"name": "Remote Desktop Protocol",           "tactic": "Lateral Movement"},
    "T1021.002": {"name": "SMB/Windows Admin Shares",          "tactic": "Lateral Movement"},
    "T1021.006": {"name": "Windows Remote Management",        "tactic": "Lateral Movement"},
    "T1550.002": {"name": "Pass the Hash",                     "tactic": "Lateral Movement"},
    "T1570":     {"name": "Lateral Tool Transfer",             "tactic": "Lateral Movement"},
    # Collection
    "T1005":     {"name": "Data from Local System",            "tactic": "Collection"},
    "T1039":     {"name": "Data from Network Shared Drive",    "tactic": "Collection"},
    "T1056.001": {"name": "Keylogging",                        "tactic": "Collection"},
    "T1113":     {"name": "Screen Capture",                    "tactic": "Collection"},
    "T1119":     {"name": "Automated Collection",              "tactic": "Collection"},
    # Command and Control
    "T1071.001": {"name": "Web Protocols",                     "tactic": "Command and Control"},
    "T1071.004": {"name": "DNS",                               "tactic": "Command and Control"},
    "T1105":     {"name": "Ingress Tool Transfer",             "tactic": "Command and Control"},
    "T1090":     {"name": "Proxy",                             "tactic": "Command and Control"},
    "T1573.001": {"name": "Symmetric Cryptography",            "tactic": "Command and Control"},
    # Exfiltration
    "T1041":     {"name": "Exfiltration Over C2 Channel",      "tactic": "Exfiltration"},
    "T1048.003": {"name": "Exfiltration Over Unencrypted Non-C2 Protocol","tactic": "Exfiltration"},
    "T1567.002": {"name": "Exfiltration to Code Repository",   "tactic": "Exfiltration"},
    # Impact
    "T1486":     {"name": "Data Encrypted for Impact",         "tactic": "Impact"},
    "T1490":     {"name": "Inhibit System Recovery",           "tactic": "Impact"},
    "T1489":     {"name": "Service Stop",                      "tactic": "Impact"},
    "T1561.002": {"name": "Disk Structure Wipe",               "tactic": "Impact"},
    "T1529":     {"name": "System Shutdown/Reboot",            "tactic": "Impact"},
}
# fmt: on

TECHNIQUE_PRIORITY: dict[str, str] = {
    "T1059.001": "critical",
    "T1059.003": "critical",
    "T1003.001": "critical",
    "T1003.002": "critical",
    "T1078":     "critical",
    "T1078.002": "critical",
    "T1190":     "critical",
    "T1547.001": "critical",
    "T1070.001": "critical",
    "T1112":     "critical",
    "T1110.001": "critical",
    "T1110.003": "critical",
    "T1021.001": "critical",
    "T1021.002": "critical",
    "T1550.002": "critical",
    "T1055":     "critical",
    "T1055.001": "critical",
    "T1041":     "critical",
    "T1486":     "critical",
    "T1490":     "critical",
    "T1566.001": "high",
    "T1566.002": "high",
    "T1053.005": "high",
    "T1082":     "high",
    "T1083":     "high",
    "T1005":     "high",
    "T1558.003": "high",
    "T1569.002": "high",
    "T1562.001": "high",
    "T1505.003": "high",
}


class CoverageCalculator:
    def __init__(self, history_file: str) -> None:
        self.history_file = Path(history_file)
        self.history: list[OperationResult] = self._load_history()

    def _load_history(self) -> list[OperationResult]:
        if not self.history_file.exists():
            return []
        try:
            raw = json.loads(self.history_file.read_text())
            return [OperationResult.model_validate(item) for item in raw]
        except Exception as e:
            logger.warning(f"Could not load history: {e}")
            return []

    def save_to_history(self, operation_result: OperationResult) -> None:
        self.history.append(operation_result)
        self.history_file.parent.mkdir(parents=True, exist_ok=True)
        data = [r.model_dump(mode="json") for r in self.history]
        self.history_file.write_text(json.dumps(data, indent=2, default=str))

    def get_detection_rate(self, operation_result: OperationResult) -> float:
        simulated = [t for t in operation_result.technique_results if t.simulated]
        if not simulated:
            return 0.0
        detected = sum(1 for t in simulated if t.detection_fired)
        return detected / len(simulated) * 100

    def get_critical_gaps(self, results: list[TechniqueResult]) -> list[TechniqueResult]:
        gaps = [r for r in results if r.gap]
        priority_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        return sorted(
            gaps,
            key=lambda r: priority_order.get(TECHNIQUE_PRIORITY.get(r.technique_id, "low"), 3),
        )

    def calculate(self, operation_result: OperationResult) -> CoverageReport:
        operation_result.compute_stats()

        # All technique results from this run keyed by technique_id
        result_map: dict[str, TechniqueResult] = {
            r.technique_id: r for r in operation_result.technique_results
        }

        # Per-tactic breakdown across ATT&CK matrix
        tactic_map: dict[str, TacticCoverage] = {}
        for tid, meta in ATTCK_MATRIX.items():
            tactic = meta["tactic"]
            if tactic not in tactic_map:
                tactic_map[tactic] = TacticCoverage(tactic=tactic)
            tc = tactic_map[tactic]
            tc.total_techniques += 1
            result = result_map.get(tid)
            if result and result.simulated:
                tc.simulated += 1
                if result.detection_fired:
                    tc.detected += 1
                else:
                    tc.gaps.append(tid)

        # Compute coverage pct per tactic
        for tc in tactic_map.values():
            tc.coverage_pct = (tc.detected / tc.simulated * 100) if tc.simulated > 0 else 0.0

        # Overall coverage across all simulated techniques in this run
        simulated = [r for r in operation_result.technique_results if r.simulated]
        detected = [r for r in simulated if r.detection_fired]
        overall = len(detected) / len(simulated) * 100 if simulated else 0.0

        # Trending: compare to previous run
        trending_up: list[str] = []
        trending_down: list[str] = []
        if self.history:
            prev = self.history[-1]
            prev_map = {r.technique_id: r for r in prev.technique_results}
            for r in operation_result.technique_results:
                prev_r = prev_map.get(r.technique_id)
                if prev_r is None:
                    continue
                if r.detection_fired and not prev_r.detection_fired:
                    trending_up.append(r.technique_id)
                elif not r.detection_fired and prev_r.detection_fired and r.simulated:
                    trending_down.append(r.technique_id)

        return CoverageReport(
            generated_at=datetime.now(tz=timezone.utc),
            operation_results=[operation_result],
            overall_coverage_pct=overall,
            by_tactic=tactic_map,
            critical_gaps=self.get_critical_gaps(operation_result.technique_results),
            trending_up=trending_up,
            trending_down=trending_down,
        )
