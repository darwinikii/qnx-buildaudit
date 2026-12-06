from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Tuple

from .models import Finding

QNX7_LEGACY_FLAGS = (
    "gcc_ntox86",
    "gcc_ntox86le",
    "gcc_ntoarmv7",
    "gcc_ntoarmv7le",
    "gcc_ntoppcbe",
    "gcc_ntomips",
    "io-pkt",
    "libsocket.so.3",
    "libc.so.4",
    "libc.so.5",
)


def audit_build_and_ifs(
    root: Path,
    target_arch: str = "aarch64le",
) -> Tuple[Dict[str, List[str]], List[Finding]]:
    """Audit QNX recursive Makefiles (common.mk, qconfig.mk) and .build IFS scripts."""
    findings: List[Finding] = []
    artifacts: Dict[str, List[str]] = {
        "makefiles": [],
        "ifs_buildfiles": [],
        "c_cpp_sources": [],
    }

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = str(path.relative_to(root))
        if any(part.startswith(".") or part in ("__pycache__", "build", "dist") for part in path.parts):
            continue

        if path.name in ("Makefile", "common.mk", "qconfig.mk") or path.suffix == ".mk":
            artifacts["makefiles"].append(rel)
            _audit_makefile(path, rel, target_arch, findings)
        elif path.suffix == ".build":
            artifacts["ifs_buildfiles"].append(rel)
            _audit_ifs_buildfile(path, rel, target_arch, findings)
        elif path.suffix in (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"):
            artifacts["c_cpp_sources"].append(rel)

    if not artifacts["makefiles"]:
        findings.append(
            Finding(
                rule_id="QNX8-BLD-001",
                severity="WARN",
                category="build",
                file=".",
                line=0,
                message="No QNX Makefile or common.mk found in project root.",
                remediation="Add a QNX recursive Makefile including 'recurse.mk' and 'qmacros.mk' / 'qtargets.mk'.",
            )
        )

    if not artifacts["ifs_buildfiles"]:
        findings.append(
            Finding(
                rule_id="QNX8-IFS-001",
                severity="INFO",
                category="ifs",
                file=".",
                line=0,
                message="No QNX Image File System (.build) boot script found.",
                remediation="Include a '.build' file for 'mkifs' if building a bootable QNX 8.0 QEMU or target image.",
            )
        )

    return artifacts, findings


def _audit_makefile(path: Path, rel: str, target_arch: str, findings: List[Finding]) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    has_qnx_toolchain = any(tok in text for tok in ("qcc", "q++", "qmacros.mk", "qtargets.mk", "recurse.mk", "QNX_TARGET"))
    if not has_qnx_toolchain:
        findings.append(
            Finding(
                rule_id="QNX8-BLD-002",
                severity="WARN",
                category="build",
                file=rel,
                line=1,
                message="Makefile does not reference QNX compiler drivers (qcc/q++) or QNX build macros (qmacros.mk).",
                remediation="Use 'CC = qcc -Vgcc_ntoaarch64le' (or '-Vgcc_ntox86_64') or QNX recursive 'common.mk' structure.",
            )
        )

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue

        for legacy in QNX7_LEGACY_FLAGS:
            if re.search(rf"(?:(?<![A-Za-z0-9_])|-V){re.escape(legacy)}(?![A-Za-z0-9_])", stripped):
                findings.append(
                    Finding(
                        rule_id="QNX8-MIG-001",
                        severity="ERROR",
                        category="qnx8-compat",
                        file=rel,
                        line=idx,
                        message=f"QNX 7.x legacy artifact '{legacy}' detected; incompatible with QNX SDP 8.0.",
                        remediation="Replace 32-bit targets with 'gcc_ntoaarch64le'/'gcc_ntox86_64' and replace 'io-pkt' with QNX 8.0 'io-sock'.",
                    )
                )

        if "gcc_ntox86_64" in stripped and target_arch.startswith("aarch64"):
            findings.append(
                Finding(
                    rule_id="QNX8-BLD-003",
                    severity="WARN",
                    category="build",
                    file=rel,
                    line=idx,
                    message="Makefile specifies 'gcc_ntox86_64' while audit target architecture is 'aarch64le'.",
                    remediation="Parameterize target variant via 'VARIANT' or pass '--arch x86_64' when auditing x86_64 builds.",
                )
            )
        if "gcc_ntoaarch64" in stripped and target_arch == "x86_64":
            findings.append(
                Finding(
                    rule_id="QNX8-BLD-003",
                    severity="WARN",
                    category="build",
                    file=rel,
                    line=idx,
                    message="Makefile specifies 'gcc_ntoaarch64' while audit target architecture is 'x86_64'.",
                    remediation="Parameterize target variant via 'VARIANT' or pass '--arch aarch64le'.",
                )
            )


def _audit_ifs_buildfile(path: Path, rel: str, target_arch: str, findings: List[Finding]) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    has_virtual = False
    has_procnto = False
    has_startup = False
    has_libc = False
    has_slogger2 = False

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if stripped.startswith("[virtual="):
            has_virtual = True
            if "x86_64" in stripped and target_arch.startswith("aarch64"):
                findings.append(
                    Finding(
                        rule_id="QNX8-IFS-002",
                        severity="WARN",
                        category="ifs",
                        file=rel,
                        line=idx,
                        message="IFS boot header targets 'x86_64' while audit target is 'aarch64le'.",
                        remediation="Use '[virtual=aarch64,raw]' for ARM64 QEMU / Raspberry Pi 5 images.",
                    )
                )
            if re.search(r"virtual=(x86|armle)\b", stripped):
                findings.append(
                    Finding(
                        rule_id="QNX8-IFS-003",
                        severity="ERROR",
                        category="qnx8-compat",
                        file=rel,
                        line=idx,
                        message="32-bit IFS '[virtual=...]' target is unsupported in QNX 8.0.",
                        remediation="Update IFS virtual header to '[virtual=x86_64,bios]' or '[virtual=aarch64,raw]'.",
                    )
                )

        if "procnto-smp" in stripped or "procnto" in stripped:
            has_procnto = True
        if "[+script]" in stripped:
            has_startup = True
        if "libc.so" in stripped:
            has_libc = True
        if "libc.so.5" in stripped or "libc.so.4" in stripped:
            findings.append(
                Finding(
                    rule_id="QNX8-IFS-004",
                    severity="ERROR",
                    category="qnx8-compat",
                    file=rel,
                    line=idx,
                    message="Outdated C runtime library version in IFS; QNX 8.0 uses 'libc.so.6'.",
                    remediation="Update IFS library entry to 'libc.so.6' (and symlink 'libc.so').",
                )
            )
        if "slogger2" in stripped:
            has_slogger2 = True
        if "io-pkt" in stripped:
            findings.append(
                Finding(
                    rule_id="QNX8-IFS-005",
                    severity="ERROR",
                    category="qnx8-compat",
                    file=rel,
                    line=idx,
                    message="Legacy 'io-pkt' networking stack referenced in IFS buildfile.",
                    remediation="QNX 8.0 uses 'io-sock' (FreeBSD-derived stack) instead of 'io-pkt'.",
                )
            )

    if not has_virtual:
        findings.append(
            Finding(
                rule_id="QNX8-IFS-006",
                severity="ERROR",
                category="ifs",
                file=rel,
                line=1,
                message="IFS buildfile missing '[virtual=...]' bootstrap header.",
                remediation="Add '[virtual=aarch64,raw]' or '[virtual=x86_64,bios]' at the top of the .build file.",
            )
        )
    if not has_procnto:
        findings.append(
            Finding(
                rule_id="QNX8-IFS-007",
                severity="ERROR",
                category="ifs",
                file=rel,
                line=1,
                message="IFS buildfile does not include QNX Neutrino microkernel ('procnto-smp-instr').",
                remediation="Include 'PATH=/proc/boot procnto-smp-instr' in the IFS boot image.",
            )
        )
    if not has_startup:
        findings.append(
            Finding(
                rule_id="QNX8-IFS-008",
                severity="ERROR",
                category="ifs",
                file=rel,
                line=1,
                message="IFS buildfile missing '[+script] startup-script' section.",
                remediation="Define '[+script] startup-script = { ... }' to initialize procnto, slogger2, and user processes.",
            )
        )
    if not has_libc:
        findings.append(
            Finding(
                rule_id="QNX8-IFS-009",
                severity="WARN",
                category="ifs",
                file=rel,
                line=1,
                message="IFS buildfile does not explicitly bundle 'libc.so.6'.",
                remediation="Add 'libc.so.6' to the IFS shared library list so dynamically linked binaries boot cleanly.",
            )
        )
    if not has_slogger2:
        findings.append(
            Finding(
                rule_id="QNX8-IFS-010",
                severity="WARN",
                category="ifs",
                file=rel,
                line=1,
                message="System logger daemon 'slogger2' not found in IFS startup.",
                remediation="Start 'slogger2 &' early in startup-script so QNX services using slog2f() capture diagnostics.",
            )
        )
