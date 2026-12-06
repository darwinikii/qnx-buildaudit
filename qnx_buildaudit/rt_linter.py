from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .models import Finding

QNX_NATIVE_APIS = (
    "ChannelCreate",
    "ChannelDestroy",
    "ConnectAttach",
    "ConnectDetach",
    "MsgSend",
    "MsgSendv",
    "MsgSendPulse",
    "MsgReceive",
    "MsgReceivev",
    "MsgReceivePulse",
    "MsgReply",
    "MsgError",
    "InterruptAttachEvent",
    "InterruptWait",
    "ThreadCtl",
    "ClockCycles",
    "SYSPAGE_ENTRY",
    "procmgr_ability",
    "procmgr_daemon",
    "slog2_register",
    "slog2f",
    "resmgr_attach",
    "dispatch_create",
)

LINUX_ONLY_APIS = {
    "epoll_create": "Use QNX ionotify() / select() or native Neutrino pulse-based IPC (MsgReceivePulse).",
    "epoll_create1": "Use QNX ionotify() / select() or native Neutrino pulse-based IPC (MsgReceivePulse).",
    "epoll_wait": "Use QNX ionotify() / select() or native Neutrino MsgReceive().",
    "eventfd": "Use QNX Neutrino pulses (MsgSendPulse / MsgReceivePulse) for lightweight thread/process signaling.",
    "signalfd": "Use QNX SignalWaitinfo() or sigwaitinfo() with dedicated signal-handling threads.",
    "timerfd_create": "Use POSIX timer_create(CLOCK_MONOTONIC, ...) with SIGEV_PULSE on QNX Neutrino.",
    "inotify_init": "Use QNX resource manager hooks or periodic stat polling; sys/inotify.h is Linux-specific.",
}

LINUX_ONLY_HEADERS = {
    "sys/epoll.h": "Replace with <sys/iofunc.h>, <sys/neutrino.h>, or POSIX <poll.h>.",
    "sys/eventfd.h": "Replace with QNX Neutrino pulses via <sys/neutrino.h>.",
    "sys/signalfd.h": "Replace with POSIX <signal.h> + sigwaitinfo().",
    "sys/timerfd.h": "Replace with POSIX <time.h> timer_create() + SIGEV_PULSE.",
    "sys/inotify.h": "Linux-only header; remove for QNX 8.0 portability.",
}

INC_RE = re.compile(r'^#\s*include\s*[<"]([^>"]+)[>"]')


def lint_realtime_and_qnx_apis(root: Path) -> Tuple[Dict[str, Any], List[Finding]]:
    """Static analysis of C/C++ files for QNX 8.0 APIs, Linuxisms, and RT determinism."""
    findings: List[Finding] = []
    qnx_api_hits: Dict[str, int] = {}
    files_scanned = 0
    rt_loop_annotations = 0

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part.startswith(".") or part in ("__pycache__", "build", "dist") for part in path.parts):
            continue
        if path.suffix not in (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"):
            continue

        files_scanned += 1
        rel = str(path.relative_to(root))
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        in_rt_critical = False
        brace_depth = 0

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()

            for api in QNX_NATIVE_APIS:
                if re.search(r"\b" + re.escape(api) + r"\b", stripped):
                    qnx_api_hits[api] = qnx_api_hits.get(api, 0) + 1

            inc_match = INC_RE.match(stripped)
            if inc_match:
                hdr = inc_match.group(1)
                if hdr in LINUX_ONLY_HEADERS:
                    findings.append(
                        Finding(
                            rule_id="QNX8-PORT-001",
                            severity="ERROR",
                            category="qnx8-compat",
                            file=rel,
                            line=idx,
                            message=f"Linux-specific header '<{hdr}>' is unavailable in QNX SDP 8.0.",
                            remediation=LINUX_ONLY_HEADERS[hdr],
                        )
                    )

            if stripped.startswith("//") or stripped.startswith("/*"):
                if "QNX_RT_CRITICAL" in stripped or "@rt-critical" in stripped:
                    in_rt_critical = True
                    brace_depth = 0
                    rt_loop_annotations += 1
                continue

            for fn, hint in LINUX_ONLY_APIS.items():
                if re.search(r"\b" + re.escape(fn) + r"\s*\(", stripped):
                    findings.append(
                        Finding(
                            rule_id="QNX8-PORT-002",
                            severity="ERROR",
                            category="qnx8-compat",
                            file=rel,
                            line=idx,
                            message=f"Linux-specific API '{fn}()' is not supported on QNX Neutrino 8.0.",
                            remediation=hint,
                        )
                    )

            if re.search(r"\bInterruptAttach\s*\(", stripped):
                findings.append(
                    Finding(
                        rule_id="QNX8-RT-001",
                        severity="WARN",
                        category="realtime",
                        file=rel,
                        line=idx,
                        message="Direct ISR registration 'InterruptAttach()' detected; QNX 8.0 recommends pulse-driven ISTs.",
                        remediation="Prefer 'InterruptAttachEvent()' with a high-priority Interrupt Service Thread (IST) for safer microkernel isolation.",
                    )
                )

            if in_rt_critical:
                brace_depth += stripped.count("{") - stripped.count("}")
                for heap_fn in ("malloc", "calloc", "realloc", "free", "new"):
                    if re.search(r"\b" + re.escape(heap_fn) + r"\b", stripped):
                        findings.append(
                            Finding(
                                rule_id="QNX8-RT-002",
                                severity="ERROR",
                                category="realtime",
                                file=rel,
                                line=idx,
                                message=f"Non-deterministic dynamic memory operation '{heap_fn}' inside @rt-critical loop.",
                                remediation="Pre-allocate static buffers or fixed-size memory pools outside the real-time loop.",
                            )
                        )
                for io_fn in ("printf", "fprintf", "fopen", "fflush", "sleep", "usleep"):
                    if re.search(r"\b" + re.escape(io_fn) + r"\s*\(", stripped):
                        findings.append(
                            Finding(
                                rule_id="QNX8-RT-003",
                                severity="WARN",
                                category="realtime",
                                file=rel,
                                line=idx,
                                message=f"Blocking/jitter-inducing call '{io_fn}()' inside @rt-critical loop.",
                                remediation="Use 'clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, ...)' for timing and ring-buffered 'slog2f()' outside the critical path.",
                            )
                        )
                if brace_depth <= 0 and "}" in stripped:
                    in_rt_critical = False

    if files_scanned > 0 and not qnx_api_hits:
        findings.append(
            Finding(
                rule_id="QNX8-API-001",
                severity="WARN",
                category="qnx8-compat",
                file=".",
                line=0,
                message="No QNX Neutrino native APIs (<sys/neutrino.h>, slog2, procmgr, etc.) detected in C/C++ sources.",
                remediation="Integrate QNX native IPC (ChannelCreate/MsgReceive), slog2 logging, or CLOCK_MONOTONIC RT scheduling.",
            )
        )

    metrics = {
        "c_cpp_files_scanned": files_scanned,
        "rt_critical_blocks_audited": rt_loop_annotations,
        "qnx_native_api_calls": qnx_api_hits,
        "total_qnx_api_references": sum(qnx_api_hits.values()),
    }
    return metrics, findings
