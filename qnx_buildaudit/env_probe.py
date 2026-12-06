from __future__ import annotations

import os
import platform
import shutil
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .models import Finding

QNX8_SUPPORTED_ARCHS = {"x86_64", "aarch64le", "aarch64"}
QNX7_DEPRECATED_ARCHS = {"x86", "armle-v7", "armle", "ppcbe", "mipsle"}

EXPECTED_HOST_TOOLS = [
    "qcc",
    "q++",
    "mkifs",
    "mkqnx6fs",
    "ntox86_64-gcc",
    "ntoaarch64-gcc",
    "nto-x86_64-ld",
    "nto-aarch64-ld",
]


def inspect_qnx_environment(
    target_arch: str = "aarch64le",
    simulate_sdp: bool = False,
) -> Tuple[bool, Dict[str, Any], List[Finding]]:
    """Inspect host QNX SDP 8.0 environment variables, compilers, and target headers."""
    findings: List[Finding] = []
    host_os = platform.system().lower()
    host_arch = platform.machine()

    if simulate_sdp:
        sdp_root = "/opt/qnx800"
        qnx_host = f"{sdp_root}/host/{host_os}/{host_arch}"
        qnx_target = f"{sdp_root}/target/qnx"
        info = {
            "mode": "simulated-qnx800-sdp",
            "host_os": host_os,
            "host_arch": host_arch,
            "QNX_HOST": qnx_host,
            "QNX_TARGET": qnx_target,
            "QNX_CONFIGURATION": os.path.expanduser("~/.qnx"),
            "sdp_version": "8.0.0 (QNX Everywhere)",
            "supported_targets": ["x86_64", "aarch64le"],
            "tools_found": EXPECTED_HOST_TOOLS,
            "target_headers_verified": [
                "sys/neutrino.h",
                "sys/syspage.h",
                "sys/slog2.h",
                "sys/procmgr.h",
                "sys/iofunc.h",
                "sys/dispatch.h",
            ],
        }
        if target_arch in QNX7_DEPRECATED_ARCHS:
            findings.append(
                Finding(
                    rule_id="QNX8-ARCH-001",
                    severity="ERROR",
                    category="qnx8-compat",
                    file="ENV:TARGET_ARCH",
                    line=0,
                    message=f"Target architecture '{target_arch}' is 32-bit and dropped in QNX SDP 8.0.",
                    remediation="Migrate build target to 64-bit 'aarch64le' (Raspberry Pi 5 / QEMU) or 'x86_64'.",
                )
            )
        return True, info, findings

    qnx_host = os.environ.get("QNX_HOST", "")
    qnx_target = os.environ.get("QNX_TARGET", "")
    qnx_cfg = os.environ.get("QNX_CONFIGURATION", "")

    if not qnx_host or not qnx_target:
        for candidate in [Path.home() / "qnx800", Path("/opt/qnx800")]:
            if candidate.exists():
                t_dir = candidate / "target" / "qnx"
                h_base = candidate / "host"
                if t_dir.exists() and h_base.exists():
                    qnx_target = str(t_dir)
                    for os_dir in h_base.iterdir():
                        for arch_dir in os_dir.iterdir():
                            if (arch_dir / "usr" / "bin" / "qcc").exists():
                                qnx_host = str(arch_dir)
                                break

    tools_found: List[str] = []
    for tool in EXPECTED_HOST_TOOLS:
        in_path = shutil.which(tool)
        in_host = Path(qnx_host) / "usr" / "bin" / tool if qnx_host else None
        if in_path or (in_host and in_host.exists()):
            tools_found.append(tool)

    headers_verified: List[str] = []
    if qnx_target:
        inc_dir = Path(qnx_target) / "usr" / "include"
        for hdr in [
            "sys/neutrino.h",
            "sys/syspage.h",
            "sys/slog2.h",
            "sys/procmgr.h",
            "sys/iofunc.h",
            "sys/dispatch.h",
        ]:
            if (inc_dir / hdr).exists():
                headers_verified.append(hdr)

    sdp_detected = bool(qnx_host and qnx_target and ("qcc" in tools_found or headers_verified))

    if not qnx_host or not qnx_target:
        findings.append(
            Finding(
                rule_id="QNX8-ENV-001",
                severity="WARN",
                category="env",
                file="ENV:QNX_HOST/QNX_TARGET",
                line=0,
                message="QNX SDP 8.0 environment variables (QNX_HOST, QNX_TARGET) are not active in this shell.",
                remediation="Source 'qnxsdp-env.sh' from your QNX SDP 8.0 installation (e.g. 'source ~/qnx800/qnxsdp-env.sh') or run with '--simulate-sdp' for offline CI static verification.",
            )
        )
    elif "qcc" not in tools_found:
        findings.append(
            Finding(
                rule_id="QNX8-ENV-002",
                severity="ERROR",
                category="env",
                file="ENV:PATH",
                line=0,
                message=f"QNX_HOST is set ({qnx_host}) but 'qcc' compiler driver was not found.",
                remediation="Ensure '$QNX_HOST/usr/bin' is on PATH and QNX SDP 8.0 host tools are installed.",
            )
        )

    if target_arch in QNX7_DEPRECATED_ARCHS:
        findings.append(
            Finding(
                rule_id="QNX8-ARCH-001",
                severity="ERROR",
                category="qnx8-compat",
                file="ENV:TARGET_ARCH",
                line=0,
                message=f"Target architecture '{target_arch}' is 32-bit and unsupported in QNX SDP 8.0.",
                remediation="Use 'aarch64le' or 'x86_64' for QNX 8.0.",
            )
        )

    info = {
        "mode": "live-host-probe",
        "host_os": host_os,
        "host_arch": host_arch,
        "QNX_HOST": qnx_host or None,
        "QNX_TARGET": qnx_target or None,
        "QNX_CONFIGURATION": qnx_cfg or None,
        "tools_found": tools_found,
        "target_headers_verified": headers_verified,
    }
    return sdp_detected, info, findings
