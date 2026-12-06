from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    file: str
    line: int
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    project_path: str
    qnx_target_arch: str
    sdp_detected: bool
    sdp_info: Dict[str, Any] = field(default_factory=dict)
    qnx_artifacts: Dict[str, List[str]] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)

    @property
    def score(self) -> int:
        penalty = 0
        for f in self.findings:
            if f.severity == "ERROR":
                penalty += 18
            elif f.severity == "WARN":
                penalty += 6
        return max(0, 100 - penalty)

    @property
    def passed(self) -> bool:
        return not any(f.severity == "ERROR" for f in self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "project_path": self.project_path,
            "qnx_target_arch": self.qnx_target_arch,
            "sdp_detected": self.sdp_detected,
            "sdp_info": self.sdp_info,
            "qnx_artifacts": self.qnx_artifacts,
            "readiness_score": self.score,
            "passed": self.passed,
            "metrics": self.metrics,
            "findings": [f.to_dict() for f in self.findings],
        }
