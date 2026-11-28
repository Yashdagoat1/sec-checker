"""Static code vulnerability scanner for Python and C/C++."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}

BUILTIN_C_RULES: list[tuple[str, str, str, str, re.Pattern[str], str]] = [
    (
        "C-MEM-001",
        "HIGH",
        "gets",
        "Unbounded input read with gets() causes guaranteed buffer overflow risk (CWE-120)",
        re.compile(r"\bgets\s*\("),
        "Replace gets(buf) with fgets(buf, sizeof(buf), stdin).",
    ),
    (
        "C-MEM-002",
        "HIGH",
        "strcpy",
        "Unbounded string copy with strcpy() risks stack/heap buffer overflow (CWE-120)",
        re.compile(r"\bstrcpy\s*\("),
        "Use strncpy() with explicit null termination or snprintf().",
    ),
    (
        "C-MEM-003",
        "HIGH",
        "strcat",
        "Unbounded string concatenation with strcat() risks buffer overflow (CWE-120)",
        re.compile(r"\bstrcat\s*\("),
        "Use strncat() with remaining buffer size or snprintf().",
    ),
    (
        "C-MEM-004",
        "HIGH",
        "sprintf",
        "Unbounded formatting with sprintf() risks buffer overflow (CWE-120)",
        re.compile(r"\bsprintf\s*\("),
        "Replace sprintf() with snprintf(buf, sizeof(buf), ...).",
    ),
    (
        "C-FMT-001",
        "HIGH",
        "printf",
        "Potential format string vulnerability: non-literal format argument (CWE-134)",
        re.compile(r"\b(?:printf|fprintf|syslog)\s*\(\s*(?:[A-Za-z_][A-Za-z0-9_]*)\s*\)"),
        'Pass a constant format literal: printf("%s", user_str).',
    ),
    (
        "C-CMD-001",
        "HIGH",
        "system",
        "OS command execution via system()/popen() risks command injection (CWE-78)",
        re.compile(r"\b(?:system|popen)\s*\("),
        "Avoid shell invocation; use execve()/posix_spawn() with fixed arguments.",
    ),
    (
        "C-INP-001",
        "MEDIUM",
        "scanf",
        "Unbounded %s in scanf() can overflow target buffer (CWE-120)",
        re.compile(r"\b(?:s?scanf|fscanf)\s*\([^;]*%s"),
        "Specify maximum field width (e.g., %63s) or use fgets().",
    ),
]


@dataclass
class VulnFinding:
    engine: str
    rule_id: str
    severity: str
    line: int
    title: str
    remediation: str
    snippet: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def detect_language(code: str, requested: str = "auto") -> str:
    """Detect language ('python', 'c', 'cpp') when requested is 'auto'."""
    if requested in ("python", "c", "cpp"):
        return requested
    if re.search(r"#\s*include\s*<|std::|cout\b|cin\b|nullptr\b|class\s+\w+\s*\{", code):
        if re.search(r"<iostream>|<vector>|<string>|std::|nullptr\b|using\s+namespace\s+std", code):
            return "cpp"
        return "c"
    if re.search(r"\bint\s+main\s*\(|\bprintf\s*\(|\bmalloc\s*\(", code):
        return "c"
    return "python"


def _map_flawfinder_severity(level: int) -> str:
    if level >= 4:
        return "HIGH"
    if level >= 2:
        return "MEDIUM"
    return "LOW"


def _run_flawfinder(file_path: str, lines: list[str]) -> tuple[list[VulnFinding], bool]:
    cmd_base = shutil.which("flawfinder")
    cmd = [cmd_base] if cmd_base else [sys.executable, "-m", "flawfinder"]
    try:
        proc = subprocess.run(
            [*cmd, "--quiet", "--csv", file_path],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return [], False

    if proc.returncode not in (0, 1) and not proc.stdout.strip():
        return [], False

    findings: list[VulnFinding] = []
    reader = csv.DictReader(io.StringIO(proc.stdout))
    for row in reader:
        try:
            line_no = int(row.get("Line") or 1)
            level = int(row.get("Level") or row.get("DefaultLevel") or 2)
        except ValueError:
            line_no, level = 1, 2
        name = (row.get("Name") or row.get("Category") or "flaw").strip()
        warning = (row.get("Warning") or "Potential C/C++ vulnerability").strip()
        suggestion = (row.get("Suggestion") or "Use a bounds-checked alternative.").strip()
        cwes = (row.get("CWEs") or "").strip()
        snippet = lines[line_no - 1].strip()[:120] if 1 <= line_no <= len(lines) else ""
        findings.append(
            VulnFinding(
                engine="flawfinder",
                rule_id=f"{name} ({cwes})" if cwes else name,
                severity=_map_flawfinder_severity(level),
                line=line_no,
                title=warning,
                remediation=suggestion,
                snippet=snippet,
            )
        )
    return findings, True


def _run_cppcheck(file_path: str, language: str, lines: list[str]) -> tuple[list[VulnFinding], bool]:
    cppcheck_bin = shutil.which("cppcheck")
    if not cppcheck_bin:
        return [], False

    std_lang = "c++" if language == "cpp" else "c"
    try:
        proc = subprocess.run(
            [
                cppcheck_bin,
                f"--language={std_lang}",
                "--enable=warning,performance,portability",
                "--template={line}::{severity}::{id}::{message}",
                "--quiet",
                file_path,
            ],
            capture_output=True,
            text=True,
            timeout=12,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return [], False

    raw_output = (proc.stderr or proc.stdout).strip()
    if not raw_output:
        return [], True

    findings: list[VulnFinding] = []
    sev_map = {"error": "HIGH", "warning": "MEDIUM", "portability": "LOW", "performance": "LOW", "style": "LOW"}
    for line in raw_output.splitlines():
        parts = line.split("::", 3)
        if len(parts) != 4:
            continue
        line_str, raw_sev, err_id, msg = parts
        if err_id in ("missingIncludeSystem", "missingInclude", "unusedFunction"):
            continue
        try:
            line_no = int(line_str)
        except ValueError:
            line_no = 1
        snippet = lines[line_no - 1].strip()[:120] if 1 <= line_no <= len(lines) else ""
        findings.append(
            VulnFinding(
                engine="cppcheck",
                rule_id=err_id,
                severity=sev_map.get(raw_sev, "MEDIUM"),
                line=line_no,
                title=msg,
                remediation="Fix the static analysis bug before compiling/deploying.",
                snippet=snippet,
            )
        )
    return findings, True


def _run_builtin_c_rules(code: str, existing: list[VulnFinding]) -> list[VulnFinding]:
    existing_keys = {(f.line, f.rule_id.split(" ")[0].lower()) for f in existing}
    findings: list[VulnFinding] = []
    for line_no, line_text in enumerate(code.splitlines(), start=1):
        stripped = line_text.strip()
        if stripped.startswith("//"):
            continue
        for rule_id, severity, symbol, title, pattern, remediation in BUILTIN_C_RULES:
            if pattern.search(line_text) and (line_no, symbol) not in existing_keys:
                findings.append(
                    VulnFinding(
                        engine="builtin-c",
                        rule_id=rule_id,
                        severity=severity,
                        line=line_no,
                        title=title,
                        remediation=remediation,
                        snippet=stripped[:120],
                    )
                )
    return findings


def _run_bandit(file_path: str, lines: list[str]) -> tuple[list[VulnFinding], bool]:
    bandit_bin = shutil.which("bandit")
    cmd = [bandit_bin] if bandit_bin else [sys.executable, "-m", "bandit"]
    try:
        proc = subprocess.run(
            [*cmd, "-f", "json", "-q", file_path],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return [], False

    if not proc.stdout.strip().startswith("{"):
        return [], False

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return [], False

    findings: list[VulnFinding] = []
    for item in data.get("results", []):
        line_no = int(item.get("line_number") or 1)
        snippet = lines[line_no - 1].strip()[:120] if 1 <= line_no <= len(lines) else ""
        findings.append(
            VulnFinding(
                engine="bandit",
                rule_id=item.get("test_id", "B000"),
                severity=str(item.get("issue_severity", "MEDIUM")).upper(),
                line=line_no,
                title=item.get("issue_text", "Python security issue"),
                remediation=item.get("more_info", "Review Bandit rule documentation."),
                snippet=snippet,
            )
        )
    return findings, True


def scan_code_vulnerabilities(code: str, language: str = "auto") -> dict:
    """Run static vulnerability checks for C/C++ or Python code."""
    if not code.strip():
        return {
            "language": language,
            "vulnerable": False,
            "risk_level": "NONE",
            "engines_used": [],
            "warnings": [],
            "findings": [],
            "summary": "No source code provided.",
        }

    lang = detect_language(code, language)
    lines = code.splitlines()
    suffix = {"python": ".py", "c": ".c", "cpp": ".cpp"}[lang]

    findings: list[VulnFinding] = []
    engines_used: list[str] = []
    warnings: list[str] = []

    with tempfile.TemporaryDirectory(prefix="vulnscan_") as tmpdir:
        src_path = os.path.join(tmpdir, f"target{suffix}")
        with open(src_path, "w", encoding="utf-8") as fh:
            fh.write(code)

        if lang in ("c", "cpp"):
            ff_findings, ff_ok = _run_flawfinder(src_path, lines)
            if ff_ok:
                engines_used.append("flawfinder")
                findings.extend(ff_findings)
            else:
                warnings.append("flawfinder unavailable on this host; used built-in C/C++ rules.")

            cc_findings, cc_ok = _run_cppcheck(src_path, lang, lines)
            if cc_ok:
                engines_used.append("cppcheck")
                findings.extend(cc_findings)
            else:
                warnings.append("cppcheck binary not installed on this host.")

            builtin_findings = _run_builtin_c_rules(code, findings)
            if builtin_findings or not ff_ok:
                engines_used.append("builtin-c")
                findings.extend(builtin_findings)
        else:
            b_findings, b_ok = _run_bandit(src_path, lines)
            if b_ok:
                engines_used.append("bandit")
                findings.extend(b_findings)
            else:
                warnings.append("bandit unavailable on this host.")

    findings.sort(key=lambda f: (f.line, -SEVERITY_ORDER.get(f.severity, 0)))
    risk = max((f.severity for f in findings), key=lambda s: SEVERITY_ORDER.get(s, 0), default="NONE")

    return {
        "language": lang,
        "vulnerable": bool(findings),
        "risk_level": risk,
        "engines_used": engines_used,
        "warnings": warnings,
        "findings": [f.to_dict() for f in findings],
        "summary": (
            f"Found {len(findings)} {lang.upper()} vulnerability finding(s) (max severity: {risk})."
            if findings
            else f"No static vulnerabilities detected in {lang.upper()} snippet."
        ),
    }
