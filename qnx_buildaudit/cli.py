from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .build_ifs_audit import audit_build_and_ifs
from .env_probe import inspect_qnx_environment
from .models import AuditReport, Finding
from .rt_linter import lint_realtime_and_qnx_apis


def run_audit(
    project_path: Path,
    target_arch: str = "aarch64le",
    simulate_sdp: bool = False,
) -> AuditReport:
    sdp_detected, sdp_info, env_findings = inspect_qnx_environment(
        target_arch=target_arch,
        simulate_sdp=simulate_sdp,
    )
    artifacts, build_findings = audit_build_and_ifs(project_path, target_arch=target_arch)
    rt_metrics, rt_findings = lint_realtime_and_qnx_apis(project_path)

    all_findings: List[Finding] = [*env_findings, *build_findings, *rt_findings]
    return AuditReport(
        project_path=str(project_path.resolve()),
        qnx_target_arch=target_arch,
        sdp_detected=sdp_detected,
        sdp_info=sdp_info,
        qnx_artifacts=artifacts,
        findings=all_findings,
        metrics=rt_metrics,
    )


def format_human_report(report: AuditReport) -> str:
    lines: List[str] = []
    status_str = "PASS" if report.passed else "FAIL"
    lines.append(f"=== qnx-buildaudit v{__version__} | QNX SDP 8.0 Readiness Report ===")
    lines.append(f"Project : {report.project_path}")
    lines.append(f"Target Arch : {report.qnx_target_arch}")
    lines.append(f"SDP Mode : {report.sdp_info.get('mode')} (detected={report.sdp_detected})")
    lines.append(f"Score : {report.score}/100 [{status_str}]")
    lines.append("")
    lines.append("Artifacts Discovered:")
    lines.append(f" Makefiles : {len(report.qnx_artifacts.get('makefiles', []))} {report.qnx_artifacts.get('makefiles', [])}")
    lines.append(f" IFS .build : {len(report.qnx_artifacts.get('ifs_buildfiles', []))} {report.qnx_artifacts.get('ifs_buildfiles', [])}")
    lines.append(f" C/C++ Sources : {len(report.qnx_artifacts.get('c_cpp_sources', []))}")
    lines.append(f" QNX Native APIs: {report.metrics.get('qnx_native_api_calls', {})}")
    lines.append(f" RT Blocks : {report.metrics.get('rt_critical_blocks_audited', 0)}")
    lines.append("")

    if not report.findings:
        lines.append("No issues detected. Target project is QNX SDP 8.0 ready.")
        return "\n".join(lines)

    lines.append(f"Findings ({len(report.findings)}):")
    for f in report.findings:
        loc = f"{f.file}:{f.line}" if f.line else f.file
        lines.append(f" [{f.severity:<5}] {f.rule_id} ({f.category}) @ {loc}")
        lines.append(f" {f.message}")
        lines.append(f" Fix: {f.remediation}")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="qnx-buildaudit",
        description="Audit QNX SDP 8.0 build configurations, IFS boot scripts, and real-time C/C++ determinism.",
    )
    subparsers = parser.add_subparsers(dest="command")

    scan_p = subparsers.add_parser("scan", help="Audit a QNX target project directory")
    scan_p.add_argument("path", nargs="?", default=".", help="Path to QNX project root")
    scan_p.add_argument(
        "--arch",
        default="aarch64le",
        help="Target QNX 8.0 architecture (default: aarch64le; also x86_64)",
    )
    scan_p.add_argument(
        "--simulate-sdp",
        action="store_true",
        help="Simulate an active QNX SDP 8.0 host toolchain for CI environments without SDP installed",
    )
    scan_p.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output report format",
    )
    scan_p.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if any ERROR-severity finding is present",
    )

    args = parser.parse_args(argv)
    if args.command != "scan":
        parser.print_help()
        return 0

    target = Path(args.path)
    if not target.exists():
        print(f"Error: path '{target}' does not exist.", file=sys.stderr)
        return 2

    report = run_audit(target, target_arch=args.arch, simulate_sdp=args.simulate_sdp)
    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_human_report(report))

    if args.strict and not report.passed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
